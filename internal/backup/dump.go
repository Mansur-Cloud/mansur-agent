package backup

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

var dumpExt = map[string]string{
	protocol.SourcePostgres: "pgdump",
	protocol.SourceMySQL:    "sql",
	protocol.SourceMongo:    "archive.gz",
	protocol.SourceRedis:    "rdb",
}

// DumpFileName is stable so the restore test can find dumps inside a snapshot.
func DumpFileName(s protocol.Source) string {
	host := s.Container
	if host == "" {
		host = fmt.Sprintf("host%d", s.Port)
	}
	name := s.Kind + "__" + sanitize(host)
	if s.Database != "" {
		name += "__" + sanitize(s.Database)
	}
	return name + "." + dumpExt[s.Kind]
}

// Dump writes a consistent database dump into dir.
func Dump(ctx context.Context, s protocol.Source, dir string) (err error) {
	defer func() {
		// a failed dump must not reach the snapshot as an empty or partial file that looks
		// like a real one at restore time (found on a real server 2026-12-19)
		if err != nil {
			_ = os.Remove(filepath.Join(dir, DumpFileName(s)))
		}
	}()
	if _, ok := dumpExt[s.Kind]; !ok {
		return fmt.Errorf("unsupported source kind %q", s.Kind)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
	defer cancel()
	path := filepath.Join(dir, DumpFileName(s))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if s.Container == "" {
		// stdout goes to a file we opened as root: the postgres user needs no access to staging
		if err := dumpNative(ctx, s, f); err != nil {
			return err
		}
		if st, err := f.Stat(); err == nil && st.Size() == 0 {
			return fmt.Errorf("пустой дамп")
		}
		return nil
	}
	if err := dbExec(ctx, s, dumpAction[s.Kind], f); err != nil {
		return err
	}
	if st, err := f.Stat(); err == nil && st.Size() == 0 {
		return fmt.Errorf("пустой дамп")
	}
	return nil
}

var kindNames = map[string]string{
	protocol.SourcePostgres: "PostgreSQL",
	protocol.SourceMySQL:    "MySQL",
	protocol.SourceMongo:    "MongoDB",
	protocol.SourceRedis:    "Redis",
}

// sourceLabel names a database for the owner in an alert: "Redis в контейнере remnawave-redis"
// instead of the key "redis:remnawave-redis/".
func sourceLabel(s protocol.Source) string {
	name := kindNames[s.Kind]
	if name == "" {
		return s.Key()
	}
	switch {
	case s.Container != "":
		name += " в контейнере " + s.Container
	case s.Port != 0:
		name += fmt.Sprintf(" на порту %d", s.Port)
	}
	if s.Database != "" {
		name += ", база " + s.Database
	}
	return name
}

// defaultDataDirs: where the images keep data when the server cannot be asked (no login).
var defaultDataDirs = map[string][]string{
	protocol.SourcePostgres: {"/var/lib/postgresql", "/bitnami/postgresql"},
	protocol.SourceMySQL:    {"/var/lib/mysql", "/bitnami/mysql", "/bitnami/mariadb"},
	protocol.SourceMongo:    {"/data/db", "/bitnami/mongodb"},
	protocol.SourceRedis:    {"/data", "/bitnami/redis", "/bitnami/valkey"},
}

// dataDirOrDefault: the host paths of a database's own files, as the server says (dataDir),
// else where its image keeps them by default.
func dataDirOrDefault(ctx context.Context, s protocol.Source) []string {
	if d := dataDir(ctx, s); len(d) > 0 {
		return d
	}
	c, err := docker.Inspect(ctx, s.Container)
	if err != nil {
		return nil
	}
	var out []string
	for _, d := range defaultDataDirs[s.Kind] {
		out = append(out, hostPaths(c.Mounts, d)...)
	}
	return out
}
