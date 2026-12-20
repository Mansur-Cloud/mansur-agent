// Package backup finds what to back up, dumps databases, runs restic and checks
// that a backup can actually be restored (tech doc section 5).
package backup

import (
	"bytes"
	"context"
	"fmt"
	"os"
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
	// databases: every server process, however it was started (instance.go)
	insts, unsupported := findInstances(ctx)
	var notes []string
	for _, u := range unsupported {
		name, where, _ := strings.Cut(u, "|")
		notes = append(notes, fmt.Sprintf("%s (%s): дамп этой базы агент не делает, её файлы копируются как есть, без проверки восстановления.", name, where))
	}
	data := map[string][]string{} // container -> its databases' own files: the dump holds them
	for _, in := range insts {
		if in.Compose != "" && !isSystemPath(in.Compose) {
			add(protocol.Source{Kind: protocol.SourcePath, Path: in.Compose})
		}
		src := in.source()
		version, image := serverVersion(ctx, in, src)
		src.Version = version
		if src.Image == "" {
			src.Image = image // outside Docker: the official image of the same version
		}
		if in.Kind == protocol.SourcePostgres {
			src.User = firstNonEmpty(envValue(in.Env, "POSTGRES_USER"), envValue(in.Env, "POSTGRESQL_USERNAME"), envValue(in.Env, "POSTGRESQL_USER"), "postgres")
			// the official image creates a database named after the user; bitnami: POSTGRESQL_DATABASE
			src.Database = firstNonEmpty(envValue(in.Env, "POSTGRES_DB"), envValue(in.Env, "POSTGRESQL_DATABASE"), src.User)
			// every database of the server, not only the default: apps often create more
			for _, db := range pgDatabases(ctx, in, src) {
				s := src
				s.Database = db
				add(s)
			}
		} else {
			add(src)
		}
		data[in.Name] = append(data[in.Name], instDataDirs(ctx, in, src)...)
	}
	// files of Docker containers: compose projects, volumes and bind mounts
	if docker.Available(ctx) {
		containers, _ := docker.List(ctx)
		for _, c := range containers {
			if c.State != "running" || strings.HasPrefix(c.Name, "mansur-rt-") {
				continue
			}
			// the compose project: docker-compose.yml, .env, app code. Also for a project of
			// databases only: their data dirs inside it are left out at backup time.
			if c.ComposeDir != "" && !isSystemPath(c.ComposeDir) {
				add(protocol.Source{Kind: protocol.SourcePath, Path: c.ComposeDir})
			}
			for _, m := range c.Mounts {
				if overlaps(m.Source, data[c.Name]) {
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

// pgDatabases lists the non-template databases of a Postgres server. On any error it
// falls back to the default database. "postgres" is skipped unless it is the default one
// (it is usually empty).
func pgDatabases(ctx context.Context, in instance, s protocol.Source) []string {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var out bytes.Buffer
	if err := instExec(ctx, in, s, `exec psql -U "$U" -d "$D" -Atc "SELECT datname FROM pg_database WHERE NOT datistemplate AND datallowconn ORDER BY datname"`, &out); err != nil {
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
