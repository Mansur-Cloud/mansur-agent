package backup

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"modernc.org/sqlite"
)

// SQLite databases are found by their file header and copied through SQLite itself.
// A plain file copy taken while the app writes can be torn (3x-ui, Marzban, Vaultwarden,
// Uptime Kuma keep everything in one SQLite file), and a host rarely has the sqlite3
// tool. The online backup API copies every page under one read lock, so the copy is a
// consistent database whatever the app, the file name or the journal mode.
//
// The copy goes to the staging dir as sqlite/<original path>. The original file stays
// in the snapshot too: a restore by hand finds it where it was, and Restore puts the
// consistent copy in its place.

const sqliteDir = "sqlite"

var sqliteMagic = []byte("SQLite format 3\x00")

// maxSQLiteFiles bounds the scan: a volume full of small caches should not turn every
// backup into thousands of copies.
const maxSQLiteFiles = 200

// isSQLite: a database file is a whole number of pages (512 to 65536 bytes) and starts
// with the SQLite header. The size test skips most files without opening them.
func isSQLite(path string, size int64) bool {
	if size < 512 || size%512 != 0 {
		return false
	}
	b, err := readHead(path, len(sqliteMagic))
	return err == nil && bytes.Equal(b, sqliteMagic)
}

// findSQLite walks the roots the way restic will (no symlinks followed, skip() for
// excluded paths) and returns the SQLite database files.
func findSQLite(ctx context.Context, roots []string, skip func(string) bool) []string {
	seen := map[string]bool{}
	var found []string
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil || len(found) >= maxSQLiteFiles {
				return fs.SkipAll
			}
			if err != nil {
				return nil // unreadable: restic reports it
			}
			if skip(p) {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || seen[p] {
				return nil
			}
			if info, err := d.Info(); err == nil && isSQLite(p, info.Size()) {
				seen[p] = true
				found = append(found, p)
			}
			return nil
		})
	}
	return found
}

// excluded approximates restic's --exclude: each pattern is matched element by element
// with filepath.Match. A pattern starting with "/" is anchored at the root, any other
// pattern matches anywhere ("node_modules", "*.log"). A match also covers what is under it.
func excluded(p string, patterns []string) bool {
	elems := strings.Split(strings.Trim(p, "/"), "/")
	for _, pat := range patterns {
		pe := strings.Split(strings.Trim(pat, "/"), "/")
		starts := 1
		if !strings.HasPrefix(pat, "/") {
			starts = len(elems)
		}
		for s := 0; s < starts && s+len(pe) <= len(elems); s++ {
			if matchElems(pe, elems[s:]) {
				return true
			}
		}
	}
	return false
}

func matchElems(pat, elems []string) bool {
	for i := range pat {
		if ok, _ := filepath.Match(pat[i], elems[i]); !ok {
			return false
		}
	}
	return true
}

// sqliteURI builds a SQLite URI filename; %, ? and # in a path would otherwise be read
// as escapes, the query or the fragment.
func sqliteURI(path, query string) string {
	p := strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(path)
	if query == "" {
		return "file:" + p
	}
	return "file:" + p + "?" + query
}

// sqliteCode returns the primary SQLite result code of err, 0 if it is not a SQLite error.
func sqliteCode(err error) int {
	var e *sqlite.Error
	if errors.As(err, &e) {
		return e.Code() & 0xff
	}
	return 0
}

// errSQLiteBusy: the app holds the database locked longer than we wait. Not a broken
// backup (the file itself is still in the snapshot), so it is logged, not alerted.
var errSQLiteBusy = errors.New("база занята приложением")

// copySQLite makes a consistent copy of the database src at dst. src is opened
// read-only and is never changed; a journal file SQLite has to create next to it
// gets the owner of src, so the app can still write afterwards.
func copySQLite(ctx context.Context, src, dst string) (err error) {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	defer keepOwner(src, sidecars(src))
	defer func() {
		if err != nil {
			_ = os.Remove(dst)
		}
	}()
	db, err := sql.Open("sqlite", sqliteURI(src, "mode=ro&_pragma=busy_timeout(20000)"))
	if err != nil {
		return err
	}
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	return conn.Raw(func(dc any) error {
		bc, ok := dc.(interface {
			NewBackup(string) (*sqlite.Backup, error)
		})
		if !ok {
			return errors.New("драйвер SQLite не умеет делать копию")
		}
		b, err := bc.NewBackup(sqliteURI(dst, ""))
		if err != nil {
			return err
		}
		// one step copies every page under a single read lock: a consistent snapshot
		for try := 1; ; try++ {
			_, err = b.Step(-1)
			if c := sqliteCode(err); c != 5 && c != 6 { // SQLITE_BUSY, SQLITE_LOCKED
				break
			}
			if try == 4 || ctx.Err() != nil {
				err = errSQLiteBusy
				break
			}
			time.Sleep(time.Duration(try) * 5 * time.Second)
		}
		if ferr := b.Finish(); err == nil {
			err = ferr
		}
		if err != nil {
			return err
		}
		// the copy keeps the source's WAL flag; in rollback mode it is one self-contained
		// file, and opening it read-only later creates no -shm next to it
		return setJournalDelete(ctx, dst)
	})
}

func setJournalDelete(ctx context.Context, file string) error {
	db, err := sql.Open("sqlite", sqliteURI(file, ""))
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.ExecContext(ctx, "PRAGMA journal_mode=DELETE")
	return err
}

var sidecarSuffixes = []string{"-wal", "-shm", "-journal"}

func sidecars(db string) map[string]bool {
	m := map[string]bool{}
	for _, s := range sidecarSuffixes {
		if _, err := os.Lstat(db + s); err == nil {
			m[db+s] = true
		}
	}
	return m
}

// keepOwner gives files that appeared next to db during the copy the owner of db.
// SQLite does this itself when it runs as root; this covers the case it does not.
func keepOwner(db string, before map[string]bool) {
	st, err := os.Stat(db)
	if err != nil {
		return
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	for _, s := range sidecarSuffixes {
		if p := db + s; !before[p] {
			_ = os.Lchown(p, int(sys.Uid), int(sys.Gid))
		}
	}
}

// verifySQLite opens a copy read-only, runs integrity_check and counts tables and the
// rows of the first 20 of them.
func verifySQLite(ctx context.Context, file string) (int, int64, error) {
	db, err := sql.Open("sqlite", sqliteURI(file, "mode=ro"))
	if err != nil {
		return 0, 0, err
	}
	defer db.Close()
	var check string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&check); err != nil {
		return 0, 0, fmt.Errorf("копия не открывается как база SQLite: %w", err)
	}
	if check != "ok" {
		return 0, 0, fmt.Errorf("копия базы SQLite повреждена: %s", check)
	}
	rs, err := db.QueryContext(ctx, `select name from sqlite_master where type='table' and name not like 'sqlite\_%' escape '\'`)
	if err != nil {
		return 0, 0, err
	}
	var names []string
	for rs.Next() {
		var n string
		if rs.Scan(&n) == nil {
			names = append(names, n)
		}
	}
	rs.Close()
	var rows int64
	for i, n := range names {
		if i == 20 {
			break
		}
		var c int64
		// a virtual table of a module this build lacks fails here: it is not data loss
		if db.QueryRowContext(ctx, `select count(*) from "`+strings.ReplaceAll(n, `"`, `""`)+`"`).Scan(&c) == nil {
			rows += c
		}
	}
	return len(names), rows, nil
}

// sqliteCopies lists the copies under a staging dir as (copy, original path) pairs.
// Only databases count: a stray -shm or -journal is not a copy.
func sqliteCopies(staging string) [][2]string {
	root := filepath.Join(staging, sqliteDir)
	var out [][2]string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		if info, err := d.Info(); err == nil && isSQLite(p, info.Size()) {
			out = append(out, [2]string{p, strings.TrimPrefix(p, root)})
		}
		return nil
	})
	return out
}

// useSQLiteCopies puts each consistent copy restored under target in place of the
// file restored at its original path, with that file's owner and mode. The old
// journal files go too: a hot journal next to the copy would be replayed into it.
//
// Everything goes through os.Root: a restored folder can be a symlink (the backup keeps
// links as they were), and following it would touch the live file instead of the restored one.
func useSQLiteCopies(target string) {
	root, err := os.OpenRoot(target)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }()
	staging := strings.TrimPrefix(filepath.Join(StagingDir(), sqliteDir), "/")
	for _, c := range sqliteCopies(filepath.Join(target, StagingDir())) {
		dst := strings.TrimPrefix(c[1], "/")
		st, err := root.Lstat(dst)
		if err != nil || !st.Mode().IsRegular() {
			continue // the original was not restored (another --include), or is not a file in here
		}
		if err := root.Rename(filepath.Join(staging, dst), dst); err != nil {
			continue
		}
		_ = root.Chmod(dst, st.Mode().Perm())
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			_ = root.Lchown(dst, int(sys.Uid), int(sys.Gid))
		}
		for _, s := range sidecarSuffixes {
			_ = root.Remove(dst + s)
		}
	}
}
