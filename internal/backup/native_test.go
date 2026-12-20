package backup

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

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
	sock := protocol.Source{Kind: protocol.SourceRedis, Path: "/run/redis/redis.sock"}
	if sock.Key() != "redis:host:/run/redis/redis.sock/" || DumpFileName(sock) != "redis__host__run_redis_redis_sock.rdb" {
		t.Fatalf("socket-only host source: key %q, file %q", sock.Key(), DumpFileName(sock))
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
