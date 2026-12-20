package backup

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

func TestParseSS(t *testing.T) {
	out := `LISTEN 0      244        127.0.0.1:5432       0.0.0.0:*    users:(("postgres",pid=812,fd=6))
LISTEN 0      244            [::1]:5432          [::]:*    users:(("postgres",pid=812,fd=5))
LISTEN 0      4096         0.0.0.0:8080       0.0.0.0:*    users:(("docker-proxy",pid=1500,fd=4))
LISTEN 0      151        127.0.0.1:3306       0.0.0.0:*    users:(("mariadbd",pid=900,fd=20))
LISTEN 0      511        127.0.0.1:6379       0.0.0.0:*    users:(("redis-server",pid=700,fd=6))
LISTEN 0      128          0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=600,fd=3))
garbage`
	ls := parseSS(out)
	if len(ls) != 5 {
		t.Fatalf("want 5 listeners (ipv6 duplicate collapsed), got %+v", ls)
	}
	var kinds []string
	for _, l := range ls {
		if k := nativeKind(l.Proc); k != "" {
			kinds = append(kinds, k)
		}
	}
	want := []string{protocol.SourceMySQL, protocol.SourcePostgres, protocol.SourceRedis}
	if len(kinds) != 3 || kinds[0] != want[0] || kinds[1] != want[1] || kinds[2] != want[2] {
		t.Fatalf("kinds = %v, want %v (sorted by port)", kinds, want)
	}
	if ls[2].PID != 812 || ls[2].Port != 5432 {
		t.Fatalf("postgres listener parsed wrong: %+v", ls[2])
	}
}

func TestMySQLImage(t *testing.T) {
	cases := map[string]string{
		"10.11.6-MariaDB-0+deb12u1": "mariadb:10.11",
		"8.0.39-0ubuntu0.24.04.2":   "mysql:8.0",
		"8.4.2":                     "mysql:8.4",
	}
	for in, want := range cases {
		if got := mysqlImage(in); got != want {
			t.Errorf("mysqlImage(%q) = %q, want %q", in, got, want)
		}
	}
	if major("16.4") != "16" {
		t.Fatal("major")
	}
}

func TestNativeSourceKeyAndFile(t *testing.T) {
	s := protocol.Source{Kind: protocol.SourcePostgres, Port: 5432, Database: "shop"}
	if s.Key() != "postgres:host:5432/shop" {
		t.Fatalf("key = %q", s.Key())
	}
	if DumpFileName(s) != "postgres__host5432__shop.pgdump" {
		t.Fatalf("file = %q", DumpFileName(s))
	}
	d := protocol.Source{Kind: protocol.SourcePostgres, Container: "db", Database: "shop"}
	if d.Key() != "postgres:db/shop" {
		t.Fatalf("docker key changed: %q", d.Key())
	}
}

func TestVerifyMySQLDumpOffline(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.sql")
	_ = os.WriteFile(good, []byte("-- MariaDB dump\nCREATE TABLE `a` (id int);\nINSERT INTO a VALUES (1);\nCREATE TABLE `b` (id int);\n-- Dump completed on 2026-12-18  3:00:01\n\n"), 0o600)
	n, _, err := verifyDumpOffline(context.Background(), protocol.Source{Kind: protocol.SourceMySQL}, good)
	if err != nil || n != 2 {
		t.Fatalf("good dump: n=%d err=%v", n, err)
	}
	cut := filepath.Join(dir, "cut.sql")
	_ = os.WriteFile(cut, []byte("CREATE TABLE `a` (id int);\nINSERT INTO a VALUES (1"), 0o600)
	if _, _, err := verifyDumpOffline(context.Background(), protocol.Source{Kind: protocol.SourceMySQL}, cut); err == nil {
		t.Fatal("truncated dump passed")
	}
}

func TestRedisPassword(t *testing.T) {
	old := redisConfigs
	defer func() { redisConfigs = old }()
	dir := t.TempDir()
	conf := filepath.Join(dir, "redis.conf")
	_ = os.WriteFile(conf, []byte("# requirepass foobared\nport 6379\nrequirepass \"s3cret\"\n"), 0o600)
	redisConfigs = []string{filepath.Join(dir, "missing.conf"), conf}
	if pw := redisPassword(6379); pw != "s3cret" {
		t.Fatalf("pw = %q", pw)
	}
}

func TestSourceLabel(t *testing.T) {
	cases := map[string]protocol.Source{
		"Redis в контейнере remnawave-redis":   {Kind: protocol.SourceRedis, Container: "remnawave-redis"},
		"PostgreSQL в контейнере db, база app": {Kind: protocol.SourcePostgres, Container: "db", Database: "app"},
		"PostgreSQL на порту 5432, база shop":  {Kind: protocol.SourcePostgres, Port: 5432, Database: "shop"},
	}
	for want, s := range cases {
		if got := sourceLabel(s); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestIsRDB(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]bool{
		"REDIS0011\xfa": true, // Redis 7, Valkey 8, KeyDB
		"VALKEY081\xfa": true, // Valkey 9 (remnawave, 2026-12-20)
		"VALKE":         false,
		"<html>":        false,
		"":              false,
	}
	for head, want := range cases {
		p := filepath.Join(dir, "dump.rdb")
		if err := os.WriteFile(p, []byte(head), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := isRDB(p); got != want {
			t.Errorf("%q: got %v", head, got)
		}
	}
	if isRDB(filepath.Join(dir, "missing.rdb")) {
		t.Error("missing file accepted")
	}
}

func TestDbKindRunning(t *testing.T) {
	c := func(env []string, args ...string) docker.Container { return docker.Container{Env: env, Args: args} }
	cases := []struct {
		c    docker.Container
		want string
	}{
		// pgvector/pgvector: not named postgres, built FROM postgres
		{c([]string{"PG_MAJOR=16"}, "docker-entrypoint.sh", "postgres"), protocol.SourcePostgres},
		{c([]string{"MARIADB_VERSION=1:11.4"}, "docker-entrypoint.sh", "mariadbd"), protocol.SourceMySQL},
		{c([]string{"VALKEY_VERSION=9.0"}, "docker-entrypoint.sh", "valkey-server", "--port", "0"), protocol.SourceRedis},
		{c([]string{"BITNAMI_APP_NAME=postgresql"}, "/opt/bitnami/scripts/postgresql/entrypoint.sh", "/opt/bitnami/scripts/postgresql/run.sh"), protocol.SourcePostgres},
		// a backup sidecar built FROM postgres runs cron, not the server
		{c([]string{"PG_MAJOR=16"}, "/bin/sh", "-c", "exec go-cron"), ""},
		// an app that happens to run something called postgres without the base image
		{c(nil, "postgres"), ""},
	}
	for _, tc := range cases {
		if got := dbKindRunning(tc.c); got != tc.want {
			t.Errorf("%v %v: got %q, want %q", tc.c.Env, tc.c.Args, got, tc.want)
		}
	}
}
