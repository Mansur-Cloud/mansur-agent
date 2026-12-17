package backup

import (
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

	"github.com/Mansur-Cloud/mansur-agent/internal/state"
	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

// RestoreTest is the main difference from hosting backups (tech doc 5.5):
//  1. take the latest snapshot; 2. restore it into a temp dir;
//  3. load each Postgres/MySQL dump into a throwaway container of the same version and
//     count rows in the biggest tables; 4. report; 5. delete everything.
//
// The quick kind restores only the database dumps (usually a small part of the snapshot),
// runs step 3 on them, and reads CheckDataPercent of the repository data with restic check.
func RestoreTest(ctx context.Context, cfg protocol.BackupConfig, lastBackupBytes int64, kind string) protocol.RestoreTestResult {
	start := time.Now()
	quick := kind == protocol.RestoreTestQuick
	res := protocol.RestoreTestResult{Kind: protocol.RestoreTestFull}
	if quick {
		res.Kind = protocol.RestoreTestQuick
	}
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
	if d, err := sys.Disk(base); err == nil && !quick && lastBackupBytes > 0 && d.FreeBytes < uint64(float64(lastBackupBytes)*2.2) {
		return done(fmt.Errorf("не хватает места для проверки восстановления: свободно %d МБ, нужно около %d МБ",
			d.FreeBytes>>20, uint64(float64(lastBackupBytes)*2.2)>>20))
	}
	dir, err := os.MkdirTemp(base, "rt-")
	if err != nil {
		return done(err)
	}
	defer os.RemoveAll(dir)

	include := ""
	if quick {
		include = StagingDir()
	}
	if !quick || hasDumps(cfg.Sources) {
		if err := r.Restore(ctx, snap.ID, dir, include); err != nil {
			return done(err)
		}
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
	if res.FilesRestored == 0 && (!quick || hasDumps(cfg.Sources)) {
		return done(errors.New("снимок восстановился пустым"))
	}

	dumpDir := filepath.Join(dir, StagingDir())
	var problems []string
	for _, s := range cfg.Sources {
		file := filepath.Join(dumpDir, DumpFileName(s))
		switch s.Kind {
		case protocol.SourcePostgres, protocol.SourceMySQL:
			tables, rows, err := verifySQLDump(ctx, s, file)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", s.Key(), err))
				continue
			}
			res.Databases++
			res.TablesChecked += tables
			res.RowsChecked += rows
		case protocol.SourceRedis:
			if b, err := readHead(file, 5); err != nil || string(b) != "REDIS" {
				problems = append(problems, s.Key()+": файл RDB повреждён или отсутствует")
			} else {
				res.Databases++
			}
		case protocol.SourceMongo:
			if b, err := readHead(file, 2); err != nil || b[0] != 0x1f || b[1] != 0x8b {
				problems = append(problems, s.Key()+": архив mongodump повреждён или отсутствует")
			} else {
				res.Databases++
			}
		}
	}
	if quick && cfg.CheckDataPercent > 0 {
		if err := r.Check(ctx, cfg.CheckDataPercent); err != nil {
			problems = append(problems, "проверка целостности хранилища: "+err.Error())
		} else {
			res.DataChecked = cfg.CheckDataPercent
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
	image := s.Image
	if image == "" {
		return 0, 0, errors.New("неизвестен образ базы для проверки")
	}
	name := randName()
	runArgs := []string{"run", "-d", "--rm", "--name", name, "--network", "none", "--memory", "1g",
		"-v", filepath.Dir(file) + ":/restore:ro"}
	var ready, load, countTables, topTables string
	switch s.Kind {
	case protocol.SourcePostgres:
		runArgs = append(runArgs, "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_PASSWORD=mansur", "-e", "POSTGRES_USER=postgres")
		ready = `psql -U postgres -tAc "select 1"`
		load = `createdb -U postgres mansur_rt && pg_restore -U postgres --no-owner --no-acl -d mansur_rt /restore/` + filepath.Base(file)
		where := `schemaname NOT IN ('pg_catalog','information_schema')`
		countTables = `psql -U postgres -d mansur_rt -tAc "select count(*) from pg_tables where ` + where + `"`
		topTables = `psql -U postgres -d mansur_rt -tAc "select format('%I.%I', schemaname, tablename) from pg_tables where ` + where +
			` order by pg_total_relation_size(format('%I.%I', schemaname, tablename)) desc limit 5"`
	case protocol.SourceMySQL:
		runArgs = append(runArgs, "-e", "MYSQL_ALLOW_EMPTY_PASSWORD=yes", "-e", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1")
		cli := `$(command -v mariadb || command -v mysql)`
		ready = cli + ` -uroot -e "select 1"`
		load = cli + ` -uroot < /restore/` + filepath.Base(file)
		where := `table_schema NOT IN ('mysql','information_schema','performance_schema','sys')`
		countTables = cli + ` -uroot -N -e "select count(*) from information_schema.tables where table_type='BASE TABLE' and ` + where + `"`
		topTables = cli + ` -uroot -N -e "select concat('` + "`" + `',table_schema,'` + "`.`" + `',table_name,'` + "`" + `') from information_schema.tables where table_type='BASE TABLE' and ` +
			where + ` order by data_length desc limit 5"`
	}
	runArgs = append(runArgs, image)
	if _, err := sys.Run(ctx, 5*time.Minute, "docker", runArgs...); err != nil {
		return 0, 0, fmt.Errorf("не удалось запустить проверочный контейнер: %w", err)
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, _ = sys.Run(c, time.Minute, "docker", "rm", "-f", name)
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
	_, loadErr := dockerExec(ctx, name, 2*time.Hour, load)

	out, err := dockerExec(ctx, name, time.Minute, countTables)
	tables, _ := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || tables == 0 {
		if loadErr != nil {
			return 0, 0, fmt.Errorf("дамп не загрузился: %v", loadErr)
		}
		return 0, 0, errors.New("после восстановления в базе нет таблиц")
	}
	// pg_restore exits non-zero on harmless warnings (e.g. missing roles); tables exist, so carry on.
	var rows int64
	top, _ := dockerExec(ctx, name, time.Minute, topTables)
	for _, t := range strings.Fields(top) {
		var countQ string
		if s.Kind == protocol.SourcePostgres {
			countQ = `psql -U postgres -d mansur_rt -tAc 'select count(*) from ` + t + `'`
		} else {
			countQ = `$(command -v mariadb || command -v mysql) -uroot -N -e 'select count(*) from ` + t + `'`
		}
		if out, err := dockerExec(ctx, name, 10*time.Minute, countQ); err == nil {
			n, _ := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
			rows += n
		}
	}
	return tables, rows, nil
}

// hasDumps reports whether the plan has sources that produce dump files.
func hasDumps(sources []protocol.Source) bool {
	for _, s := range sources {
		switch s.Kind {
		case protocol.SourcePostgres, protocol.SourceMySQL, protocol.SourceMongo, protocol.SourceRedis:
			return true
		}
	}
	return false
}
