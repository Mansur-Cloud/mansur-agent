package backup

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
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
//  3. load each database dump into a throwaway container of the same image and count
//     tables and rows (keys, documents); run integrity_check on each SQLite copy;
//  4. report; 5. delete everything.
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
	for _, c := range sqliteCopies(dumpDir) {
		if err := verifySQLiteInto(ctx, c[0], &res); err != nil {
			problems = append(problems, fmt.Sprintf("SQLite %s: %v", c[1], err))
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

// throwaway is a network-less server of the dump's own image that a check loads the
// dump into. Its data is thrown away with it.
type throwaway struct {
	name     string
	image    string
	hadImage bool
}

// startThrowaway runs the image with extra docker-run flags and command, and waits
// until ready (a shell command inside it) succeeds twice in a row: the official images
// restart once after init. A server that stops on its own fails at once, with its log.
func startThrowaway(ctx context.Context, image, dumpDir string, hadImage bool, memLimit int64, flags, cmd []string, ready string) (*throwaway, error) {
	t := &throwaway{name: randName(), image: image, hadImage: hadImage}
	args := []string{"run", "-d", "--name", t.name, "--network", "none",
		"--memory", strconv.FormatInt(memLimit>>20, 10) + "m",
		// under host memory pressure the kernel kills the check, not the owner's services
		"--oom-score-adj", "1000",
		"-v", dumpDir + ":/restore:ro"}
	args = append(append(append(args, flags...), image), cmd...)
	if _, err := sys.Run(ctx, 5*time.Minute, "docker", args...); err != nil {
		t.stop()
		return nil, fmt.Errorf("не удалось запустить проверочный контейнер: %w", err)
	}
	okInRow := 0
	deadline := time.Now().Add(3 * time.Minute)
	for okInRow < 2 {
		if time.Now().After(deadline) {
			t.stop()
			return nil, errors.New("проверочная база не запустилась за 3 минуты")
		}
		if _, err := dockerExec(ctx, t.name, 10*time.Second, ready); err == nil {
			okInRow++
		} else {
			okInRow = 0
			if running, _ := sys.Run(ctx, 10*time.Second, "docker", "inspect", "-f", "{{.State.Running}}", t.name); running == "false" {
				logs, _ := t.logs(ctx)
				t.stop()
				return nil, &stoppedError{logs}
			}
		}
		time.Sleep(2 * time.Second)
	}
	return t, nil
}

// stoppedError: the throwaway server exited by itself, usually because it could not
// read the dump. Its last log lines say why.
type stoppedError struct{ logs string }

func (e *stoppedError) Error() string {
	return "проверочная база остановилась, не загрузив дамп: " + e.logs
}

func (t *throwaway) logs(ctx context.Context) (string, error) {
	// docker logs writes the container's stderr to its own stderr
	cmd := exec.CommandContext(ctx, "docker", "logs", "--tail", "5", t.name)
	out, err := cmd.CombinedOutput()
	return sys.Tail(strings.TrimSpace(string(out)), 400), err
}

func (t *throwaway) stop() {
	c, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	// -v: the database images declare a VOLUME, and `rm -f` without it leaves the loaded
	// copy behind as an anonymous volume (~270 MB per check on the test server)
	_, _ = sys.Run(c, time.Minute, "docker", "rm", "-f", "-v", t.name)
	if !t.hadImage {
		// pulled only for this check (databases from apt): give the space back
		_, _ = sys.Run(c, time.Minute, "docker", "image", "rm", t.image)
	}
}

// asRoot runs a script as root inside the throwaway: images that run as their own user
// (percona, bitnami) cannot read the restored dump, which is root's and 0600
// ("Permission denied", 2026-12-20).
func (t *throwaway) asRoot(ctx context.Context, timeout time.Duration, script string, args ...string) (string, error) {
	return sys.Run(ctx, timeout, "docker", append([]string{"exec", "-u", "0", t.name, "sh", "-c", script, "sh"}, args...)...)
}

// throwawayRoom says whether the host can afford a throwaway server for a dump of this
// size: free space on Docker's disk and memory for the limit. When it cannot, the dump
// gets the lighter offline check: a full disk or a swapping host would hurt the owner's
// services more than a lighter check hurts us.
func throwawayRoom(ctx context.Context, dumpBytes int64, hadImage bool, memNeed int64) (memLimit int64, ok bool) {
	if du, err := sys.Disk(docker.RootDir(ctx)); err == nil && du.FreeBytes < checkDiskNeed(dumpBytes, hadImage) {
		return 0, false
	}
	avail := sys.MemInfo()["MemAvailable"] * 1024
	memLimit = checkMemLimit(avail)
	if memNeed > memLimit {
		// a bigger limit is allowed when half of the free memory still covers it
		if memNeed > avail/2 || memNeed > 2<<30 {
			return 0, false
		}
		memLimit = memNeed
	}
	return memLimit, true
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
	memLimit, ok := throwawayRoom(ctx, st.Size(), hadImage, 0)
	if !ok {
		return verifyDumpOffline(ctx, s, file)
	}
	var flags []string
	var ready, load, countTables, topTables, dumpTables string
	switch s.Kind {
	case protocol.SourcePostgres:
		// bitnami takes POSTGRES_PASSWORD but not the trust method, so psql inside gets PGPASSWORD.
		// The image's own POSTGRES_USER stays: supabase/postgres initializes as supabase_admin
		// and does not start under another name.
		flags = []string{"-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_PASSWORD=mansur", "-e", "PGPASSWORD=mansur"}
		ready = `psql -U "${POSTGRES_USER:-postgres}" -d postgres -tAc "select 1"`
		load = `createdb -U "${POSTGRES_USER:-postgres}" mansur_rt && pg_restore -U "${POSTGRES_USER:-postgres}" --no-owner --no-acl -d mansur_rt /restore/` + filepath.Base(file)
		dumpTables = `pg_restore -l /restore/` + filepath.Base(file) + ` | grep -c " TABLE "`
		where := `schemaname NOT IN ('pg_catalog','information_schema')`
		countTables = `psql -U "${POSTGRES_USER:-postgres}" -d mansur_rt -tAc "select count(*) from pg_tables where ` + where + `"`
		topTables = `psql -U "${POSTGRES_USER:-postgres}" -d mansur_rt -tAc "select format('%I.%I', schemaname, tablename) from pg_tables where ` + where +
			` order by pg_total_relation_size(format('%I.%I', schemaname, tablename)) desc limit 5"`
	case protocol.SourceMySQL:
		flags = []string{"-e", "MYSQL_ALLOW_EMPTY_PASSWORD=yes", "-e", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1", "-e", "ALLOW_EMPTY_PASSWORD=yes"}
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
	t, err := startThrowaway(ctx, image, filepath.Dir(file), hadImage, memLimit, flags, nil, ready)
	if err != nil {
		return 0, 0, err
	}
	defer t.stop()
	_, loadErr := t.asRoot(ctx, 2*time.Hour, load)

	out, err := dockerExec(ctx, t.name, time.Minute, countTables)
	tables, _ := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || tables == 0 {
		if loadErr != nil {
			return 0, 0, fmt.Errorf("дамп не загрузился: %w", loadErr)
		}
		// an app that has not created its tables yet (fresh install) is not a broken backup
		if n, _ := t.asRoot(ctx, time.Minute, dumpTables); strings.TrimSpace(n) == "0" {
			return 0, 0, nil
		}
		return 0, 0, errors.New("после восстановления в базе нет таблиц")
	}
	// pg_restore exits non-zero on harmless warnings (e.g. missing roles); tables exist, so carry on.
	var rows int64
	top, _ := dockerExec(ctx, t.name, time.Minute, topTables)
	for _, tb := range strings.Fields(top) {
		var countQ string
		if s.Kind == protocol.SourcePostgres {
			countQ = `psql -U "${POSTGRES_USER:-postgres}" -d mansur_rt -tAc 'select count(*) from ` + tb + `'`
		} else {
			schema, table, _ := strings.Cut(tb, ".")
			countQ = `$(command -v mariadb || command -v mysql) -uroot -N -e 'select count(*) from ` + "`" + schema + "`.`" + table + "`'"
		}
		if out, err := dockerExec(ctx, t.name, 10*time.Minute, countQ); err == nil {
			n, _ := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
			rows += n
		}
	}
	return tables, rows, nil
}

// Redis and MongoDB are checked the same way, with the server binary started straight
// from the image as root: no entrypoint, no auth, nothing that depends on how a given
// image wraps the server. Redis loads the RDB at start, so a dump it cannot read stops
// it. The counts are databases and keys, or collections and documents.
const (
	// the first server binary the image has; $1 is the dump's file name
	redisServe = `for b in valkey-server redis-server keydb-server; do
  command -v $b >/dev/null && exec $b --dir /restore --dbfilename "$1" --save "" --appendonly no --port 6379 --bind 127.0.0.1
done
echo "в образе нет redis-server" >&2; exit 1`
	rtRedisCLI = `$(command -v valkey-cli || command -v redis-cli || command -v keydb-cli)`
	redisReady = `[ "$(` + rtRedisCLI + ` PING)" = PONG ]`
	// "dbs keys" from INFO keyspace: db0:keys=12,expires=0,avg_ttl=0
	redisCount = rtRedisCLI + ` INFO keyspace | awk -F'[:=,]' '/^db[0-9]+:/{d++; k+=$3} END{print d+0, k+0}'`

	mongoServe = `mkdir -p /tmp/mansur-rt && exec mongod --dbpath /tmp/mansur-rt --bind_ip 127.0.0.1 --port 27017 --nounixsocket --wiredTigerCacheSizeGB 0.25`
	mongoShell = `$(command -v mongosh || command -v mongo) --quiet --port 27017`
	mongoReady = mongoShell + ` --eval 'db.adminCommand({ping: 1}).ok' | grep -q 1`
	mongoLoad  = `mongorestore --port 27017 --gzip --archive="/restore/$1"`
	// "collections documents" over the owner's databases
	mongoCount = mongoShell + ` --eval '
var c = 0, d = 0;
db.adminCommand({listDatabases: 1}).databases.forEach(function (x) {
  if (["admin", "local", "config"].indexOf(x.name) >= 0) return;
  var s = db.getSiblingDB(x.name);
  s.getCollectionNames().forEach(function (n) {
    if (n.indexOf("system.") === 0) return;
    c++; d += s.getCollection(n).estimatedDocumentCount();
  });
});
print(c + " " + d);'`
)

// verifyKVDump checks a Redis or MongoDB dump in a throwaway server. Returns
// (databases or collections, keys or documents).
func verifyKVDump(ctx context.Context, s protocol.Source, file string) (int, int64, error) {
	st, err := os.Stat(file)
	if err != nil {
		return 0, 0, errors.New("дампа нет в снимке")
	}
	if st.Size() == 0 {
		return 0, 0, errors.New("дамп пустой")
	}
	var memNeed int64
	var flags, cmd []string
	var ready, count string
	base := filepath.Base(file)
	switch s.Kind {
	case protocol.SourceRedis:
		// the whole dataset sits in memory; an RDB grows several times when loaded
		memNeed = 5*st.Size() + 64<<20
		flags = []string{"-u", "0", "--entrypoint", "sh"}
		cmd = []string{"-c", redisServe, "sh", base}
		ready, count = redisReady, redisCount
	case protocol.SourceMongo:
		// mongod's smallest cache is 256 MB, plus the server itself
		memNeed = 512<<20 + 3*st.Size()
		flags = []string{"-u", "0", "--entrypoint", "sh"}
		cmd = []string{"-c", mongoServe}
		ready, count = mongoReady, mongoCount
	}
	if s.Image == "" || !docker.Available(ctx) {
		return verifyKVOffline(s, file)
	}
	hadImage := docker.HasImage(ctx, s.Image)
	memLimit, ok := throwawayRoom(ctx, st.Size(), hadImage, memNeed)
	if !ok {
		return verifyKVOffline(s, file)
	}
	t, err := startThrowaway(ctx, s.Image, filepath.Dir(file), hadImage, memLimit, flags, cmd, ready)
	var stopped *stoppedError
	if errors.As(err, &stopped) && strings.Contains(strings.ToLower(stopped.logs), "module") {
		// the data uses a Redis module (RedisJSON, RediSearch) that a bare server lacks:
		// the dump is not broken, only this check cannot read it
		return verifyKVOffline(s, file)
	}
	if err != nil {
		return 0, 0, err
	}
	defer t.stop()
	if s.Kind == protocol.SourceMongo {
		if _, err := t.asRoot(ctx, 2*time.Hour, mongoLoad, base); err != nil {
			return 0, 0, fmt.Errorf("дамп не загрузился: %w", err)
		}
	}
	out, err := dockerExec(ctx, t.name, 10*time.Minute, count)
	if err != nil {
		return 0, 0, fmt.Errorf("не удалось посчитать данные после восстановления: %w", err)
	}
	var n int
	var items int64
	if _, err := fmt.Sscan(lastLine(out), &n, &items); err != nil {
		return 0, 0, fmt.Errorf("непонятный ответ проверочной базы: %q", sys.Tail(out, 200))
	}
	// an empty Redis or a fresh app with no collections is not a broken backup
	return n, items, nil
}

// verifyKVOffline is the check when no throwaway server can run: the RDB header, or a
// gzip stream that reads to the end (a truncated archive fails).
func verifyKVOffline(s protocol.Source, file string) (int, int64, error) {
	switch s.Kind {
	case protocol.SourceRedis:
		if !isRDB(file) {
			return 0, 0, errors.New("файл RDB повреждён или отсутствует")
		}
	case protocol.SourceMongo:
		f, err := os.Open(file)
		if err != nil {
			return 0, 0, errors.New("архива mongodump нет в снимке")
		}
		defer f.Close()
		zr, err := gzip.NewReader(f)
		if err != nil {
			return 0, 0, errors.New("архив mongodump повреждён")
		}
		// read to the end to find a truncated archive; nothing is kept, so a big stream costs only time
		if _, err := io.Copy(io.Discard, zr); err != nil { //nolint:gosec // our own dump, discarded
			return 0, 0, fmt.Errorf("архив mongodump повреждён: %w", err)
		}
	}
	return 0, 0, nil
}

// isRDB: Redis and KeyDB start the file with "REDIS", Valkey 9 with "VALKEY" (RDB 80+).
// Only "REDIS" was accepted, and every Valkey 9 backup failed its restore test (remnawave,
// 2026-12-20). Only the offline check reads the header now: the throwaway server
// knows its own format.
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
	var tables int
	var rows int64
	var err error
	switch s.Kind {
	case protocol.SourcePostgres, protocol.SourceMySQL:
		tables, rows, err = verifySQLDump(ctx, s, file)
	case protocol.SourceRedis, protocol.SourceMongo:
		tables, rows, err = verifyKVDump(ctx, s, file)
	default:
		return nil
	}
	if err != nil {
		return err
	}
	res.Databases++
	res.TablesChecked += tables
	res.RowsChecked += rows
	return nil
}

// verifySQLiteInto checks a consistent SQLite copy and adds its counts to res.
func verifySQLiteInto(ctx context.Context, file string, res *protocol.RestoreTestResult) error {
	tables, rows, err := verifySQLite(ctx, file)
	if err != nil {
		return err
	}
	res.Databases++
	res.TablesChecked += tables
	res.RowsChecked += rows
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
