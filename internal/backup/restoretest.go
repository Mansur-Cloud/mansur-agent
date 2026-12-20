package backup

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
	"github.com/Mansur-Cloud/mansur-agent/internal/state"
	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

// RestoreTest is the main difference from hosting backups (tech doc 5.5):
//  1. take the latest snapshot; 2. restore it into a temp dir;
//  3. load each Postgres/MySQL dump into a throwaway container of the same version and
//     count rows in the biggest tables; 4. report; 5. delete everything.
//
// This is the full test: the snapshot is downloaded from storage. The quick test between
// full ones runs inside the backup (RunVerified) and downloads nothing.
func RestoreTest(ctx context.Context, cfg protocol.BackupConfig, lastBackupBytes int64) protocol.RestoreTestResult {
	start := time.Now()
	res := protocol.RestoreTestResult{Kind: protocol.RestoreTestFull}
	done := func(err error) protocol.RestoreTestResult {
		res.DurationS = int(time.Since(start).Seconds())
		if err != nil {
			res.OK = false
			res.Error = err.Error()
		}
		return res
	}
	r, err := NewRestic(cfg)
	if err != nil {
		return done(err)
	}
	snaps, err := r.Snapshots(ctx)
	if err != nil {
		return done(err)
	}
	if len(snaps) == 0 {
		return done(errors.New("в хранилище нет ни одного снимка"))
	}
	snap := snaps[len(snaps)-1]
	res.SnapshotID = snap.ID

	base := filepath.Join(state.VarDir, "restore-test")
	_ = os.MkdirAll(base, 0o700)
	// Not enough space is reported, not silently skipped (tech doc 5.5).
	if d, err := sys.Disk(base); err == nil && lastBackupBytes > 0 && d.FreeBytes < uint64(float64(lastBackupBytes)*2.2) {
		return done(fmt.Errorf("не хватает места для проверки восстановления: свободно %d МБ, нужно около %d МБ",
			d.FreeBytes>>20, uint64(float64(lastBackupBytes)*2.2)>>20))
	}
	dir, err := os.MkdirTemp(base, "rt-")
	if err != nil {
		return done(err)
	}
	defer os.RemoveAll(dir)

	if err := r.Restore(ctx, snap.ID, dir, ""); err != nil {
		return done(err)
	}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, err := d.Info(); err == nil {
				res.FilesRestored++
				res.BytesRestored += info.Size()
			}
		}
		return nil
	})
	if res.FilesRestored == 0 {
		return done(errors.New("снимок восстановился пустым"))
	}

	dumpDir := filepath.Join(dir, StagingDir())
	var problems []string
	for _, s := range cfg.Sources {
		if err := verifyDump(ctx, s, filepath.Join(dumpDir, DumpFileName(s)), &res); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", sourceLabel(s), err))
		}
	}
	if len(problems) > 0 {
		return done(errors.New(strings.Join(problems, "; ")))
	}
	res.OK = true
	return done(nil)
}

func readHead(path string, n int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := make([]byte, n)
	_, err = f.Read(b)
	return b, err
}

// checkMemLimit caps the throwaway database server at half of the memory the host has free,
// between 256 MB and 1 GB: on a 2 GB server with 400 MB free a fixed 1 GB pushes the
// owner's services out.
func checkMemLimit(availBytes int64) int64 {
	const lo, hi = 256 << 20, 1 << 30
	return min(max(availBytes/2, lo), hi)
}

// checkDiskNeed is the free space a throwaway restore needs on Docker's disk: the loaded
// database (about three times the dump with indexes), a margin, and the image if it must be pulled.
func checkDiskNeed(dumpBytes int64, hadImage bool) uint64 {
	need := 3*dumpBytes + 512<<20
	if !hadImage {
		need += 1 << 30
	}
	return uint64(need)
}

func randName() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return "mansur-rt-" + hex.EncodeToString(b)
}

func dockerExec(ctx context.Context, name string, timeout time.Duration, script string) (string, error) {
	return sys.Run(ctx, timeout, "docker", "exec", name, "sh", "-c", script)
}

// verifySQLDump loads a dump into a throwaway, network-less container of the same
// image and counts tables and rows. Returns (tables, rows checked).
func verifySQLDump(ctx context.Context, s protocol.Source, file string) (int, int64, error) {
	st, err := os.Stat(file)
	if err != nil {
		return 0, 0, errors.New("дампа нет в снимке")
	}
	if st.Size() == 0 {
		return 0, 0, errors.New("дамп пустой")
	}
	if !docker.Available(ctx) {
		// a host without Docker (databases from apt): no throwaway server to load into,
		// so check the dump's own structure instead
		return verifyDumpOffline(ctx, s, file)
	}
	image := s.Image
	if image == "" {
		return 0, 0, errors.New("неизвестен образ базы для проверки")
	}
	hadImage := docker.HasImage(ctx, image)
	if du, err := sys.Disk(docker.RootDir(ctx)); err == nil && du.FreeBytes < checkDiskNeed(st.Size(), hadImage) {
		// not enough room for a throwaway server: a full disk would hurt the owner's services
		// more than a lighter check hurts us
		return verifyDumpOffline(ctx, s, file)
	}
	name := randName()
	runArgs := []string{"run", "-d", "--rm", "--name", name, "--network", "none",
		"--memory", strconv.FormatInt(checkMemLimit(sys.MemInfo()["MemAvailable"]*1024)>>20, 10) + "m",
		// under host memory pressure the kernel kills the check, not the owner's services
		"--oom-score-adj", "1000",
		"-v", filepath.Dir(file) + ":/restore:ro"}
	var ready, load, countTables, topTables, dumpTables string
	switch s.Kind {
	case protocol.SourcePostgres:
		// bitnami takes POSTGRES_PASSWORD but not the trust method, so psql inside gets PGPASSWORD.
		// The image's own POSTGRES_USER stays: supabase/postgres initializes as supabase_admin
		// and does not start under another name.
		runArgs = append(runArgs, "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_PASSWORD=mansur", "-e", "PGPASSWORD=mansur")
		ready = `psql -U "${POSTGRES_USER:-postgres}" -d postgres -tAc "select 1"`
		load = `createdb -U "${POSTGRES_USER:-postgres}" mansur_rt && pg_restore -U "${POSTGRES_USER:-postgres}" --no-owner --no-acl -d mansur_rt /restore/` + filepath.Base(file)
		dumpTables = `pg_restore -l /restore/` + filepath.Base(file) + ` | grep -c " TABLE "`
		where := `schemaname NOT IN ('pg_catalog','information_schema')`
		countTables = `psql -U "${POSTGRES_USER:-postgres}" -d mansur_rt -tAc "select count(*) from pg_tables where ` + where + `"`
		topTables = `psql -U "${POSTGRES_USER:-postgres}" -d mansur_rt -tAc "select format('%I.%I', schemaname, tablename) from pg_tables where ` + where +
			` order by pg_total_relation_size(format('%I.%I', schemaname, tablename)) desc limit 5"`
	case protocol.SourceMySQL:
		runArgs = append(runArgs, "-e", "MYSQL_ALLOW_EMPTY_PASSWORD=yes", "-e", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1", "-e", "ALLOW_EMPTY_PASSWORD=yes")
		cli := `$(command -v mariadb || command -v mysql)`
		ready = cli + ` -uroot -e "select 1"`
		load = cli + ` -uroot < /restore/` + filepath.Base(file)
		// tables of the owner's databases: an --all-databases dump also creates mysql.* (\140 is a backtick)
		dumpTables = `awk '/^USE /{d=$2; gsub("[\140;]","",d)} /^CREATE TABLE/ && d!="mysql" && d!="sys" && d!="performance_schema" {n++} END{print n+0}' /restore/` + filepath.Base(file)
		where := `table_schema NOT IN ('mysql','information_schema','performance_schema','sys')`
		countTables = cli + ` -uroot -N -e "select count(*) from information_schema.tables where table_type='BASE TABLE' and ` + where + `"`
		// no backticks here: inside sh double quotes they are command substitution
		topTables = cli + ` -uroot -N -e "select concat(table_schema,'.',table_name) from information_schema.tables where table_type='BASE TABLE' and ` +
			where + ` order by data_length desc limit 5"`
	}
	runArgs = append(runArgs, image)
	if _, err := sys.Run(ctx, 5*time.Minute, "docker", runArgs...); err != nil {
		return 0, 0, fmt.Errorf("не удалось запустить проверочный контейнер: %w", err)
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		// -v: the database images declare a VOLUME, and `rm -f` without it leaves the loaded
		// copy behind as an anonymous volume (~270 MB per check on the test server)
		_, _ = sys.Run(c, time.Minute, "docker", "rm", "-f", "-v", name)
		if !hadImage {
			// pulled only for this check (databases from apt): give the space back
			_, _ = sys.Run(c, time.Minute, "docker", "image", "rm", image)
		}
	}()

	// wait until the server is really up (the official images restart once after init)
	okInRow := 0
	deadline := time.Now().Add(3 * time.Minute)
	for okInRow < 2 {
		if time.Now().After(deadline) {
			return 0, 0, errors.New("проверочная база не запустилась за 3 минуты")
		}
		if _, err := dockerExec(ctx, name, 10*time.Second, ready); err == nil {
			okInRow++
		} else {
			okInRow = 0
		}
		time.Sleep(2 * time.Second)
	}
	// as root: images that run as their own user (percona, bitnami) cannot read the
	// restored dump, which is root's and 0600 ("Permission denied", 2026-12-20)
	_, loadErr := sys.Run(ctx, 2*time.Hour, "docker", "exec", "-u", "0", name, "sh", "-c", load)

	out, err := dockerExec(ctx, name, time.Minute, countTables)
	tables, _ := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || tables == 0 {
		if loadErr != nil {
			return 0, 0, fmt.Errorf("дамп не загрузился: %w", loadErr)
		}
		// an app that has not created its tables yet (fresh install) is not a broken backup
		if n, _ := sys.Run(ctx, time.Minute, "docker", "exec", "-u", "0", name, "sh", "-c", dumpTables); strings.TrimSpace(n) == "0" {
			return 0, 0, nil
		}
		return 0, 0, errors.New("после восстановления в базе нет таблиц")
	}
	// pg_restore exits non-zero on harmless warnings (e.g. missing roles); tables exist, so carry on.
	var rows int64
	top, _ := dockerExec(ctx, name, time.Minute, topTables)
	for _, t := range strings.Fields(top) {
		var countQ string
		if s.Kind == protocol.SourcePostgres {
			countQ = `psql -U "${POSTGRES_USER:-postgres}" -d mansur_rt -tAc 'select count(*) from ` + t + `'`
		} else {
			schema, table, _ := strings.Cut(t, ".")
			countQ = `$(command -v mariadb || command -v mysql) -uroot -N -e 'select count(*) from ` + "`" + schema + "`.`" + table + "`'"
		}
		if out, err := dockerExec(ctx, name, 10*time.Minute, countQ); err == nil {
			n, _ := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
			rows += n
		}
	}
	return tables, rows, nil
}

// isRDB: Redis and KeyDB start the file with "REDIS", Valkey 9 with "VALKEY" (RDB 80+).
// Only "REDIS" was accepted, and every Valkey 9 backup failed its restore test (remnawave,
// 2026-12-20).
func isRDB(file string) bool {
	b, err := readHead(file, 6)
	if err != nil {
		return false
	}
	return strings.HasPrefix(string(b), "REDIS") || string(b) == "VALKEY"
}

// verifyDump checks one database dump and adds its counts to res. Files and volumes are
// not dumps and pass through.
func verifyDump(ctx context.Context, s protocol.Source, file string, res *protocol.RestoreTestResult) error {
	switch s.Kind {
	case protocol.SourcePostgres, protocol.SourceMySQL:
		tables, rows, err := verifySQLDump(ctx, s, file)
		if err != nil {
			return err
		}
		res.Databases++
		res.TablesChecked += tables
		res.RowsChecked += rows
	case protocol.SourceRedis:
		if !isRDB(file) {
			return errors.New("файл RDB повреждён или отсутствует")
		}
		res.Databases++
	case protocol.SourceMongo:
		if b, err := readHead(file, 2); err != nil || b[0] != 0x1f || b[1] != 0x8b {
			return errors.New("архив mongodump повреждён или отсутствует")
		}
		res.Databases++
	}
	return nil
}

// verifyDumpOffline checks a dump without loading it anywhere: pg_restore --list reads
// the whole archive table of contents (fails on a truncated or corrupt file), a
// mysqldump file must end with its "Dump completed" trailer. Returns tables found.
func verifyDumpOffline(ctx context.Context, s protocol.Source, file string) (int, int64, error) {
	switch s.Kind {
	case protocol.SourcePostgres:
		if !sys.Has("pg_restore") {
			return 0, 0, errors.New("нет ни Docker, ни pg_restore для проверки дампа")
		}
		out, err := sys.Run(ctx, 10*time.Minute, "pg_restore", "--list", file)
		if err != nil {
			return 0, 0, fmt.Errorf("дамп повреждён: %w", err)
		}
		n := strings.Count(out, " TABLE DATA ")
		if n == 0 {
			return 0, 0, errors.New("в дампе нет таблиц")
		}
		return n, 0, nil
	case protocol.SourceMySQL:
		f, err := os.Open(file)
		if err != nil {
			return 0, 0, err
		}
		defer f.Close()
		tables := 0
		var last string
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 64<<20) // extended INSERT lines are long
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "CREATE TABLE ") {
				tables++
			}
			if strings.TrimSpace(line) != "" {
				last = line
			}
		}
		if err := sc.Err(); err != nil {
			return 0, 0, fmt.Errorf("дамп не читается: %w", err)
		}
		if !strings.HasPrefix(last, "-- Dump completed") {
			return 0, 0, errors.New("дамп оборван: нет строки о завершении")
		}
		if tables == 0 {
			return 0, 0, errors.New("в дампе нет таблиц")
		}
		return tables, 0, nil
	}
	return 0, 0, nil
}
