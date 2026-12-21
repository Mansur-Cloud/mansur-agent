package backup

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/Mansur-Cloud/mansur-agent/internal/state"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

func fakeUsers(t *testing.T) {
	t.Helper()
	old := userName
	userName = func(uid int) string { return map[int]string{0: "root", 110: "mysql", 111: "redis", 1000: "dev"}[uid] }
	t.Cleanup(func() { userName = old })
}

// Only a server of the system gets root's access on the host; a process that is merely named
// like a database runs with its owner's rights.
func TestExecUser(t *testing.T) {
	fakeUsers(t)
	for _, c := range []struct {
		name string
		in   instance
		want int
	}{
		{"mysql package", instance{Kind: protocol.SourceMySQL, Runtime: "host", UID: 110}, 0},
		{"redis as root", instance{Kind: protocol.SourceRedis, Runtime: "host", UID: 0}, 0},
		{"a user's own mysqld", instance{Kind: protocol.SourceMySQL, Runtime: "host", UID: 1000}, 1000},
		{"another service's account", instance{Kind: protocol.SourceMySQL, Runtime: "host", UID: 111}, 111},
		{"mongod of an unknown uid", instance{Kind: protocol.SourceMongo, Runtime: "host", UID: 4242}, 4242},
		{"postgres", instance{Kind: protocol.SourcePostgres, Runtime: "host", UID: 999}, 999},
		{"redis in a container", instance{Kind: protocol.SourceRedis, Runtime: "docker", UID: 999}, 999},
		{"mysql in a container", instance{Kind: protocol.SourceMySQL, Runtime: "docker", UID: 999}, 0},
	} {
		if uid, _ := execUser(c.in); uid != c.want {
			t.Errorf("%s: uid %d, want %d", c.name, uid, c.want)
		}
	}
}

func TestExecEnvTakesOnlyLogins(t *testing.T) {
	fakeUsers(t)
	oldEtc, oldProc := state.EtcDir, procRoot
	state.EtcDir, procRoot = t.TempDir(), t.TempDir()
	t.Cleanup(func() { state.EtcDir, procRoot = oldEtc, oldProc })
	env := []string{"PATH=/custom/bin", "LD_PRELOAD=/x.so", "LD_LIBRARY_PATH=/opt/lib", "BASH_ENV=/x", "HOME=/data",
		"MANSUR_DB_PASSWORD=no", "MYSQL_ROOT_PASSWORD=pw", "APP_REDIS_PASS=pw2", "PGDATA=/d"}
	has := func(env []string, kv string) bool { return slices.Contains(env, kv) }

	host := execEnv(instance{Kind: protocol.SourceMySQL, Runtime: "host", UID: 1000, Env: env}, protocol.Source{Kind: protocol.SourceMySQL, Port: 3306})
	cont := execEnv(instance{Kind: protocol.SourceMySQL, Runtime: "docker", UID: 999, Env: env}, protocol.Source{Kind: protocol.SourceMySQL, Container: "db"})
	for _, e := range [][]string{host, cont} {
		for _, bad := range []string{"LD_PRELOAD=/x.so", "LD_LIBRARY_PATH=/opt/lib", "BASH_ENV=/x", "MANSUR_DB_PASSWORD=no"} {
			if has(e, bad) {
				t.Errorf("%s passed on: %v", bad, e)
			}
		}
		for _, good := range []string{"MYSQL_ROOT_PASSWORD=pw", "APP_REDIS_PASS=pw2", "PGDATA=/d"} {
			if !has(e, good) {
				t.Errorf("%s lost: %v", good, e)
			}
		}
	}
	if !has(host, "PATH="+defaultPath) || has(host, "HOME=/root") || has(host, "HOME=/data") {
		t.Errorf("host: %v", host)
	}
	if !has(cont, "PATH=/custom/bin") || !has(cont, "HOME=/data") || !has(cont, "MANSUR_LD_LIBRARY_PATH=/opt/lib") {
		t.Errorf("container: %v", cont)
	}
}

// A secret file is read from the container's own files, not through a link to the host's.
func TestReadInside(t *testing.T) {
	old := procRoot
	procRoot = t.TempDir()
	t.Cleanup(func() { procRoot = old })
	outside := filepath.Join(t.TempDir(), "host")
	secrets := filepath.Join(procRoot, strconv.Itoa(7), "root", "run", "secrets")
	for _, err := range []error{os.WriteFile(outside, []byte("host"), 0o600), os.MkdirAll(secrets, 0o755),
		os.WriteFile(filepath.Join(secrets, "real"), []byte("pw"), 0o600),
		os.Symlink("real", filepath.Join(secrets, "link")), os.Symlink(outside, filepath.Join(secrets, "out"))} {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"/run/secrets/real", "/run/secrets/link"} {
		if b, err := readInside(7, p); err != nil || string(b) != "pw" {
			t.Errorf("%s: %q %v", p, b, err)
		}
	}
	if b, err := readInside(7, "/run/secrets/out"); err == nil {
		t.Errorf("read a file of the host: %q", b)
	}
}

func TestRestoreTakesOnlySnapshotIDs(t *testing.T) {
	for id, want := range map[string]bool{"a4b10019": true, "": false, "latest": false, "-a4b10019": false, "--help": false, "a4b10019 x": false, "a4b1\n0019": false} {
		if got := snapshotID.MatchString(id); got != want {
			t.Errorf("%q: %v, want %v", id, got, want)
		}
	}
	if _, err := Restore(context.Background(), protocol.BackupConfig{}, protocol.RestoreArgs{SnapshotID: "--help"}); err == nil {
		t.Error("Restore took an option for an id")
	}
}

// A folder that was a symlink in the backup must not lead the copy to the live file.
func TestUseSQLiteCopiesStaysInTarget(t *testing.T) {
	target, live := t.TempDir(), t.TempDir()
	liveDB := filepath.Join(live, "app.db")
	if err := os.WriteFile(liveDB, []byte("live"), 0o600); err != nil {
		t.Fatal(err)
	}
	cp := filepath.Join(target, StagingDir(), sqliteDir, "srv/data/app.db")
	_ = os.MkdirAll(filepath.Dir(cp), 0o700)
	newDB(t, cp, "delete", 1)
	_ = os.MkdirAll(filepath.Join(target, "srv"), 0o755)
	if err := os.Symlink(live, filepath.Join(target, "srv/data")); err != nil {
		t.Fatal(err)
	}
	useSQLiteCopies(target)
	if b, _ := os.ReadFile(liveDB); string(b) != "live" {
		t.Fatal("the live file was replaced")
	}
}
