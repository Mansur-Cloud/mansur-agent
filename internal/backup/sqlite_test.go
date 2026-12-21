package backup

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

func TestExcluded(t *testing.T) {
	pats := []string{"node_modules", "*.log", "/var/lib/docker/overlay2", "/srv/*/cache", "app/tmp"}
	for p, want := range map[string]bool{
		"/srv/site/node_modules":              true,
		"/srv/site/node_modules/x/db.sqlite":  true,
		"/var/log/app.log":                    true,
		"/var/lib/docker/overlay2/abc/merged": true,
		"/var/lib/docker/volumes/x":           false,
		"/srv/shop/cache/db":                  true,
		"/srv/shop/data/db":                   false,
		"/opt/app/tmp/x.db":                   true,
		"/opt/app/data/x.db":                  false,
		"/etc/x-ui/x-ui.db":                   false,
	} {
		if got := excluded(p, pats); got != want {
			t.Errorf("excluded(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestSQLiteURI(t *testing.T) {
	if got := sqliteURI("/a b/x?1#2%.db", "mode=ro"); got != "file:/a b/x%3f1%232%25.db?mode=ro" {
		t.Fatal(got)
	}
}

func newDB(t *testing.T, path, journal string, rows int) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		"pragma journal_mode=" + journal,
		"create table users(id integer primary key, name text)",
		`create table "odd ""name"""(x)`,
	} {
		if _, err := db.ExecContext(context.Background(), q); err != nil {
			t.Fatal(q, err)
		}
	}
	for i := 0; i < rows; i++ {
		if _, err := db.ExecContext(context.Background(), "insert into users(name) values (?)", "u"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFindAndVerifySQLite(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "app", "data.bin") // found by the header, not by the name
	_ = os.MkdirAll(filepath.Dir(db), 0o755)
	newDB(t, db, "wal", 3)
	_ = os.MkdirAll(filepath.Join(dir, "node_modules"), 0o755)
	newDB(t, filepath.Join(dir, "node_modules", "skip.db"), "delete", 1)
	_ = os.WriteFile(filepath.Join(dir, "app", "fake.db"), make([]byte, 4096), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "app", "short.db"), []byte("SQLite format 3\x00"), 0o644)

	found := findSQLite(context.Background(), []string{dir, db}, func(p string) bool { return excluded(p, DefaultExcludes) })
	if len(found) != 1 || found[0] != db {
		t.Fatalf("found %v, want only %s", found, db)
	}

	dst := filepath.Join(t.TempDir(), "copy", "data.bin")
	if err := copySQLite(context.Background(), db, dst); err != nil {
		t.Fatal(err)
	}
	tables, rows, err := verifySQLite(context.Background(), dst)
	if err != nil || tables != 2 || rows != 3 {
		t.Fatalf("verify: tables %d rows %d err %v", tables, rows, err)
	}
	// the copy of a WAL database is one file, and checking it leaves nothing next to it
	for _, s := range sidecarSuffixes {
		if _, err := os.Stat(dst + s); err == nil {
			t.Errorf("%s appeared next to the copy", dst+s)
		}
	}

	// a torn copy: the second half of the file is gone
	b, _ := os.ReadFile(dst)
	bad := filepath.Join(t.TempDir(), "bad.db")
	_ = os.WriteFile(bad, append(b[:len(b)/2], make([]byte, len(b)-len(b)/2)...), 0o600)
	if _, _, err := verifySQLite(context.Background(), bad); err == nil {
		t.Fatal("a damaged copy passed the check")
	}
	if _, _, err := verifySQLite(context.Background(), filepath.Join(dir, "app", "fake.db")); err == nil {
		t.Fatal("a file of zeros passed the check")
	}
}

// TestCopySQLiteUnderWriter copies a database while another process writes to it in
// transactions that keep two tables the same size. A torn copy breaks that, or the file.
func TestCopySQLiteUnderWriter(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3 for the writer process")
	}
	const writer = `
import sqlite3, sys, time
c = sqlite3.connect(sys.argv[1], isolation_level=None, timeout=30)
c.execute("pragma journal_mode=" + sys.argv[2])
c.execute("create table if not exists a(x)")
c.execute("create table if not exists b(x)")
print("ready", flush=True)
end = time.time() + float(sys.argv[3])
while time.time() < end:
    c.execute("begin immediate")
    for _ in range(50):
        c.execute("insert into a values(randomblob(700))")
        c.execute("insert into b values(randomblob(700))")
    c.execute("commit")
`
	for _, journal := range []string{"wal", "delete"} {
		t.Run(journal, func(t *testing.T) {
			db := filepath.Join(t.TempDir(), "live.db")
			cmd := exec.CommandContext(context.Background(), "python3", "-c", writer, db, journal, "4")
			out, _ := cmd.StdoutPipe()
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cmd.Wait() }()
			buf := make([]byte, 6)
			_, _ = out.Read(buf) // "ready"
			time.Sleep(300 * time.Millisecond)
			for i := 0; i < 5; i++ {
				dst := filepath.Join(t.TempDir(), "copy.db")
				if err := copySQLite(context.Background(), db, dst); err != nil {
					t.Fatalf("copy %d: %v", i, err)
				}
				if _, _, err := verifySQLite(context.Background(), dst); err != nil {
					t.Fatalf("copy %d: %v", i, err)
				}
				c, _ := sql.Open("sqlite", sqliteURI(dst, "mode=ro"))
				var a, b int
				err := c.QueryRowContext(context.Background(), "select (select count(*) from a), (select count(*) from b)").Scan(&a, &b)
				c.Close()
				if err != nil || a != b {
					t.Fatalf("copy %d is torn: a=%d b=%d err=%v", i, a, b, err)
				}
				time.Sleep(200 * time.Millisecond)
			}
		})
	}
}

// TestCopySQLiteKeepsOwner: the agent runs as root, the app as its own user. Whatever
// SQLite creates next to the app's database must stay writable by the app.
func TestCopySQLiteKeepsOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o777)
	db := filepath.Join(dir, "app.db")
	newDB(t, db, "wal", 1) // closed: no -wal and -shm left
	_ = os.Chown(db, 65534, 65534)
	if err := copySQLite(context.Background(), db, filepath.Join(t.TempDir(), "c.db")); err != nil {
		t.Fatal(err)
	}
	for _, s := range sidecarSuffixes {
		if st, err := os.Stat(db + s); err == nil && st.Sys().(*syscall.Stat_t).Uid != 65534 {
			t.Errorf("%s was left owned by uid %d", db+s, st.Sys().(*syscall.Stat_t).Uid)
		}
	}
}

func TestUseSQLiteCopies(t *testing.T) {
	target := t.TempDir()
	orig := filepath.Join(target, "etc", "x-ui", "x-ui.db")
	_ = os.MkdirAll(filepath.Dir(orig), 0o755)
	_ = os.WriteFile(orig, []byte("torn"), 0o640)
	_ = os.WriteFile(orig+"-wal", []byte("old wal"), 0o640)
	cp := filepath.Join(target, StagingDir(), sqliteDir, "etc", "x-ui", "x-ui.db")
	_ = os.MkdirAll(filepath.Dir(cp), 0o700)
	newDB(t, cp, "delete", 1)
	_ = os.WriteFile(cp+"-shm", make([]byte, 32768), 0o600) // not a copy of its own
	// a copy whose original was not restored stays where it is
	other := filepath.Join(target, StagingDir(), sqliteDir, "opt", "app", "a.db")
	_ = os.MkdirAll(filepath.Dir(other), 0o700)
	newDB(t, other, "delete", 1)

	want, _ := os.ReadFile(cp)
	if n := len(sqliteCopies(filepath.Join(target, StagingDir()))); n != 2 {
		t.Fatalf("%d copies listed, want 2 (the -shm is not one)", n)
	}
	useSQLiteCopies(target)
	if b, _ := os.ReadFile(orig); !bytes.Equal(b, want) {
		t.Fatalf("original not replaced: %q", b[:min(len(b), 16)])
	}
	if st, _ := os.Stat(orig); st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v, want 0640", st.Mode().Perm())
	}
	if _, err := os.Stat(orig + "-wal"); err == nil {
		t.Fatal("the old -wal would be replayed into the copy")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("a copy without a restored original was moved")
	}
}

func TestVerifySQLiteInto(t *testing.T) {
	db := filepath.Join(t.TempDir(), "a.db")
	newDB(t, db, "delete", 2)
	var res protocol.RestoreTestResult
	if err := verifySQLiteInto(context.Background(), db, &res); err != nil || res.Databases != 1 || res.TablesChecked != 2 || res.RowsChecked != 2 {
		t.Fatalf("%+v %v", res, err)
	}
}
