// Package backup finds what to back up, dumps databases, runs restic and checks
// that a backup can actually be restored (tech doc section 5).
package backup

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

// ConfigPaths are always included: small, and without them a restore is painful (tech doc 5.2).
var ConfigPaths = []string{"/etc/nginx", "/etc/caddy", "/etc/systemd/system", "/etc/crontab", "/etc/cron.d",
	"/var/spool/cron/crontabs", "/etc/letsencrypt", "/etc/docker/daemon.json"}

// DefaultExcludes: images, caches, dependencies and logs are not backed up.
var DefaultExcludes = []string{"node_modules", ".cache", "__pycache__", ".venv", "*.log", "/var/lib/docker/overlay2", "/var/lib/docker/image"}

func imageName(image string) string {
	// "docker.io/library/postgres:16-alpine" -> "postgres"
	img := image
	if i := strings.LastIndex(img, "@"); i >= 0 {
		img = img[:i]
	}
	if i := strings.LastIndex(img, ":"); i > strings.LastIndex(img, "/") {
		img = img[:i]
	}
	return path.Base(img)
}

func imageTag(image string) string {
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		return image[i+1:]
	}
	return "latest"
}

// notServer: tools named after a database that hold no data of their own. Taken for the
// database, each would fail its dump on every backup: "бэкап не прошёл" for nothing.
var notServer = []string{"exporter", "backup", "express", "commander", "insight", "admin", "sentinel", "operator", "dump", "cron", "bouncer", "proxy"}

// dbKind classifies a container by its image.
func dbKind(image string) string {
	name := imageName(image)
	for _, w := range notServer {
		if strings.Contains(name, w) {
			return ""
		}
	}
	switch {
	case strings.Contains(name, "postgres") || strings.Contains(name, "postgis") || strings.Contains(name, "timescale") || name == "supabase-postgres" ||
		strings.HasPrefix(name, "pgvector") || strings.HasPrefix(name, "pgvecto-rs"):
		return protocol.SourcePostgres
	case strings.Contains(name, "mysql") || strings.Contains(name, "mariadb") || strings.Contains(name, "percona"):
		return protocol.SourceMySQL
	case strings.HasPrefix(name, "mongo"):
		return protocol.SourceMongo
	case strings.HasPrefix(name, "redis") || strings.HasPrefix(name, "valkey") || strings.HasPrefix(name, "keydb"):
		return protocol.SourceRedis
	}
	return ""
}

// serverBins: the main process of a database container. Images not named after their
// database (pgvector/pgvector, found 2026-12-20: its data volume was copied as raw files
// instead of a dump) are recognized by the base image's variables plus this command, so a
// backup sidecar built FROM postgres (it runs cron, not postgres) is not taken for a server.
var serverBins = map[string]string{
	"postgres": protocol.SourcePostgres, "mysqld": protocol.SourceMySQL, "mariadbd": protocol.SourceMySQL,
	"mongod": protocol.SourceMongo, "redis-server": protocol.SourceRedis, "valkey-server": protocol.SourceRedis, "keydb-server": protocol.SourceRedis,
}

// baseEnv: variables the official images set, inherited by images built on them.
var baseEnv = map[string]string{
	"PG_MAJOR": protocol.SourcePostgres, "MYSQL_MAJOR": protocol.SourceMySQL, "MARIADB_VERSION": protocol.SourceMySQL,
	"MONGO_MAJOR": protocol.SourceMongo, "REDIS_VERSION": protocol.SourceRedis, "VALKEY_VERSION": protocol.SourceRedis,
}

// bitnamiApps: bitnami images run their server from a run.sh, so BITNAMI_APP_NAME alone decides.
var bitnamiApps = map[string]string{
	"postgresql": protocol.SourcePostgres, "mysql": protocol.SourceMySQL, "mariadb": protocol.SourceMySQL,
	"mongodb": protocol.SourceMongo, "redis": protocol.SourceRedis, "valkey": protocol.SourceRedis,
}

// serverProcs: the server process of each database, by its command name. What runs in the
// container decides, not what the image is called: pgvector/pgvector was copied as files
// for lack of "postgres" in its name, and postgres-exporter, mongo-express or
// postgres-backup-local were taken for databases and failed their dump on every backup.
var serverProcs = map[string]string{
	"postgres": protocol.SourcePostgres, "mysqld": protocol.SourceMySQL, "mariadbd": protocol.SourceMySQL,
	"mongod": protocol.SourceMongo, "redis-server": protocol.SourceRedis, "valkey-server": protocol.SourceRedis, "keydb-server": protocol.SourceRedis,
}

// unsupportedProcs: databases found but not dumped; the plan says so instead of keeping quiet.
var unsupportedProcs = map[string]string{
	"dragonfly": "Dragonfly", "clickhouse": "ClickHouse", "clickhouse-serv": "ClickHouse", "clickhouse-server": "ClickHouse",
	"cockroach": "CockroachDB", "influxd": "InfluxDB",
}

// containerKinds: the databases running in a container, and the name of one it found but
// cannot dump. A container can hold several (all-in-one images: GitLab, Discourse).
func containerKinds(ctx context.Context, c docker.Container) (kinds []string, unsupported string) {
	procs, err := docker.Processes(ctx, c.Name)
	if err != nil {
		// no `docker top` (rootless, a restricted socket): fall back on the image
		k := dbKind(c.Image)
		if k == "" {
			k = dbKindRunning(c)
		}
		if k != "" {
			kinds = append(kinds, k)
		}
		return kinds, ""
	}
	seen := map[string]bool{}
	for _, p := range procs {
		if k := serverProcs[p]; k != "" && !seen[k] {
			// redis-server --sentinel only watches other servers and has no data
			if k == protocol.SourceRedis && strings.Contains(strings.Join(c.Args, " "), "sentinel") {
				continue
			}
			seen[k] = true
			kinds = append(kinds, k)
		}
		if n := unsupportedProcs[p]; n != "" {
			unsupported = n
		}
	}
	return kinds, unsupported
}

// dbKindRunning recognizes a database container whose image name says nothing.
func dbKindRunning(c docker.Container) string {
	if k := bitnamiApps[c.EnvVar("BITNAMI_APP_NAME")]; k != "" {
		return k
	}
	for _, a := range c.Args {
		k := serverBins[path.Base(a)]
		if k == "" {
			continue
		}
		for key, kind := range baseEnv {
			if kind == k && c.EnvVar(key) != "" {
				return k
			}
		}
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

var systemPrefixes = []string{"/proc", "/sys", "/dev", "/run", "/var/run", "/tmp", "/var/lib/docker/containers", "/etc/localtime", "/etc/timezone", "/usr", "/lib", "/bin"}

func isSystemPath(p string) bool {
	if p == "/" || strings.HasSuffix(p, ".sock") {
		return true
	}
	for _, pre := range systemPrefixes {
		if p == pre || strings.HasPrefix(p, pre+"/") {
			return true
		}
	}
	return false
}

// Discover proposes a backup plan from running containers and from databases installed
// on the host (tech doc 3.3 step 4). Database volumes and data directories are NOT
// copied as files: a dump is consistent, raw files are not. Notes are what was found
// but cannot be backed up automatically; the bot shows them to the user.
func Discover(ctx context.Context) ([]protocol.Source, []string) {
	var out []protocol.Source
	var dockerNotes []string
	seen := map[string]bool{}
	add := func(s protocol.Source) {
		if s.Kind == protocol.SourcePath {
			if fi, err := os.Stat(s.Path); err == nil && !fi.IsDir() {
				s.File = true
			}
		}
		if !seen[s.Key()] {
			seen[s.Key()] = true
			out = append(out, s)
		}
	}
	if docker.Available(ctx) {
		containers, _ := docker.List(ctx)
		for _, c := range containers {
			if c.State != "running" || strings.HasPrefix(c.Name, "mansur-rt-") {
				continue
			}
			// the compose project: docker-compose.yml, .env, app code. Also for a project of
			// databases only: their data dirs inside it are left out at backup time (dataDirs).
			if c.ComposeDir != "" && !isSystemPath(c.ComposeDir) {
				add(protocol.Source{Kind: protocol.SourcePath, Path: c.ComposeDir})
			}
			kinds, unsupported := containerKinds(ctx, c)
			if unsupported != "" {
				dockerNotes = append(dockerNotes, fmt.Sprintf("%s в контейнере %s: дамп этой базы агент не делает, её файлы копируются как есть, без проверки восстановления.", unsupported, c.Name))
			}
			var data []string // the databases' own files: the dump holds them
			for _, kind := range kinds {
				version := dbVersion(ctx, c, kind)
				src := protocol.Source{Kind: kind, Container: c.Name, Version: version, Image: c.Image}
				if kind == protocol.SourcePostgres {
					src.User = firstNonEmpty(c.EnvVar("POSTGRES_USER"), c.EnvVar("POSTGRESQL_USERNAME"), c.EnvVar("POSTGRESQL_USER"), "postgres")
					// the official image creates a database named after the user; bitnami: POSTGRESQL_DATABASE
					src.Database = firstNonEmpty(c.EnvVar("POSTGRES_DB"), c.EnvVar("POSTGRESQL_DATABASE"), src.User)
					// every database in the container, not only POSTGRES_DB: apps often create more
					for _, db := range pgDatabases(ctx, src) {
						s := src
						s.Database = db
						add(s)
					}
				} else {
					add(src)
				}
				data = append(data, dataDirOrDefault(ctx, src)...)
			}
			for _, m := range c.Mounts {
				if overlaps(m.Source, data) {
					continue
				}
				switch {
				case m.Type == "volume" && m.Source != "":
					add(protocol.Source{Kind: protocol.SourceVolume, Path: m.Source, Container: c.Name})
				case m.Type == "bind" && !isSystemPath(m.Source):
					add(protocol.Source{Kind: protocol.SourcePath, Path: m.Source, Container: c.Name})
				}
			}
		}
	}
	native, notes := discoverNative(ctx)
	notes = append(dockerNotes, notes...)
	for _, s := range native {
		add(s)
	}
	for _, p := range appDataPaths {
		if fi, err := os.Stat(sys.Path(p)); err == nil && fi.IsDir() && !coveredBy(out, p) {
			add(protocol.Source{Kind: protocol.SourcePath, Path: p})
		}
	}
	for _, p := range siteRoots() {
		if !coveredBy(out, p) {
			add(protocol.Source{Kind: protocol.SourcePath, Path: p})
		}
	}
	notes = append(notes, panelNotes()...)
	sort.SliceStable(out, func(i, j int) bool { return kindOrder(out[i].Kind) < kindOrder(out[j].Kind) })
	return out, notes
}

// appDataPaths: VPN panels and servers installed without Docker by their own scripts.
// 3x-ui keeps its users, inbounds and keys in /etc/x-ui/x-ui.db, and none of it was in
// the plan (2026-12-20).
var appDataPaths = []string{
	"/etc/x-ui",           // 3x-ui, x-ui
	"/etc/wireguard",      // WireGuard
	"/etc/amnezia",        // AmneziaWG
	"/usr/local/etc/xray", // Xray from the official install script
	"/etc/sing-box",
	"/etc/hysteria",
	"/etc/openvpn",
}

// coveredBy: a path already in the plan contains p (a compose project inside /var/www).
func coveredBy(sources []protocol.Source, p string) bool {
	for _, s := range sources {
		if s.Kind == protocol.SourcePath && (s.Path == p || strings.HasPrefix(p, strings.TrimSuffix(s.Path, "/")+"/")) {
			return true
		}
	}
	return false
}

func kindOrder(k string) int {
	switch k {
	case protocol.SourcePostgres, protocol.SourceMySQL, protocol.SourceMongo, protocol.SourceRedis:
		return 0
	case protocol.SourceVolume:
		return 1
	}
	return 2
}

func dbVersion(ctx context.Context, c docker.Container, kind string) string {
	var args []string
	switch kind {
	case protocol.SourcePostgres:
		args = []string{"postgres", "--version"}
	case protocol.SourceMySQL:
		args = []string{"sh", "-c", "mysqld --version 2>/dev/null || mariadbd --version"}
	default:
		return imageTag(c.Image)
	}
	out, err := sys.Run(ctx, 10*time.Second, "docker", append([]string{"exec", c.Name}, args...)...)
	if err != nil {
		return imageTag(c.Image)
	}
	for _, f := range strings.Fields(out) {
		if len(f) > 0 && f[0] >= '0' && f[0] <= '9' && strings.Contains(f, ".") {
			return strings.TrimRight(f, ",")
		}
	}
	return imageTag(c.Image)
}

// pgDatabases lists the non-template databases of a Postgres container. On any error it
// falls back to the default database. "postgres" is skipped unless it is the default one
// (it is usually empty).
func pgDatabases(ctx context.Context, s protocol.Source) []string {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var out bytes.Buffer
	if err := dbExec(ctx, s, `exec psql -U "$U" -d "$D" -Atc "SELECT datname FROM pg_database WHERE NOT datistemplate AND datallowconn ORDER BY datname"`, &out); err != nil {
		return []string{s.Database}
	}
	return parsePgDatabases(out.String(), s.Database)
}

// overlaps: p is one of dirs, inside one, or holds one.
func overlaps(p string, dirs []string) bool {
	for _, d := range dirs {
		if p == d || strings.HasPrefix(p, d+"/") || strings.HasPrefix(d, p+"/") {
			return true
		}
	}
	return false
}

func parsePgDatabases(out, def string) []string {
	dbs := []string{def}
	for _, line := range strings.Split(out, "\n") {
		db := strings.TrimSpace(line)
		if db == "" || db == def || db == "postgres" {
			continue
		}
		dbs = append(dbs, db)
	}
	return dbs
}
