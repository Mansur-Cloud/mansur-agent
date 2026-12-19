// Package backup finds what to back up, dumps databases, runs restic and checks
// that a backup can actually be restored (tech doc section 5).
package backup

import (
	"context"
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

// dbKind classifies a container by its image.
func dbKind(image string) string {
	name := imageName(image)
	switch {
	case strings.Contains(name, "postgres") || strings.Contains(name, "postgis") || strings.Contains(name, "timescale") || name == "supabase-postgres":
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
	if docker.Available(ctx) {
		containers, _ := docker.List(ctx)
		for _, c := range containers {
			if c.State != "running" || strings.HasPrefix(c.Name, "mansur-rt-") {
				continue
			}
			switch kind := dbKind(c.Image); kind {
			case protocol.SourcePostgres:
				user := c.EnvVar("POSTGRES_USER")
				if user == "" {
					user = "postgres"
				}
				def := c.EnvVar("POSTGRES_DB")
				if def == "" {
					def = user // the official image creates a database named after the user
				}
				version := dbVersion(ctx, c, kind)
				// every database in the container, not only POSTGRES_DB: apps often create more
				for _, db := range pgDatabases(ctx, c, user, def) {
					add(protocol.Source{Kind: kind, Container: c.Name, Database: db, User: user, Version: version, Image: c.Image})
				}
				continue
			case protocol.SourceMySQL, protocol.SourceMongo, protocol.SourceRedis:
				add(protocol.Source{Kind: kind, Container: c.Name, Version: dbVersion(ctx, c, kind), Image: c.Image})
				continue
			}
			for _, m := range c.Mounts {
				switch {
				case m.Type == "volume" && m.Source != "":
					add(protocol.Source{Kind: protocol.SourceVolume, Path: m.Source, Container: c.Name})
				case m.Type == "bind" && !isSystemPath(m.Source):
					add(protocol.Source{Kind: protocol.SourcePath, Path: m.Source, Container: c.Name})
				}
			}
			// the compose project: docker-compose.yml, .env, app code
			if c.ComposeDir != "" && !isSystemPath(c.ComposeDir) {
				add(protocol.Source{Kind: protocol.SourcePath, Path: c.ComposeDir})
			}
		}
	}
	native, notes := discoverNative(ctx)
	for _, s := range native {
		add(s)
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

// pgDatabases lists the non-template databases of a Postgres container. Inside the
// official image local socket connections are trusted, so no password is needed. On any
// error it falls back to the default database. "postgres" is skipped unless it is the
// default one (it is usually empty).
func pgDatabases(ctx context.Context, c docker.Container, user, def string) []string {
	out, err := sys.Run(ctx, 15*time.Second, "docker", "exec", c.Name, "psql", "-U", user, "-d", def, "-Atc",
		"SELECT datname FROM pg_database WHERE NOT datistemplate AND datallowconn ORDER BY datname")
	if err != nil {
		return []string{def}
	}
	return parsePgDatabases(out, def)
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
