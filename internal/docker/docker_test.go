package docker

import (
	"strings"
	"testing"
)

func TestParseTop(t *testing.T) {
	// real `docker top -o pid,comm,args` output: supabase/postgres (Nix wrapper), valkey, a shell
	out := "PID                 COMMAND             COMMAND\n" +
		"11080               .postgres-wrapp     /usr/bin/postgres -D /etc/postgresql\n" +
		"11278               .postgres-wrapp     postgres: main: checkpointer\n" +
		"12001               valkey-server       valkey-server *:6379\n" +
		"12002               sh                  /bin/sh -c sleep infinity\n"
	got := parseTop(out)
	want := []string{".postgres-wrapp", "postgres", "valkey-server", "sh"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("parseTop = %v, want %v", got, want)
	}
	if n := progName(".postgres-wrapped"); n != "postgres" {
		t.Fatal(n)
	}
}
