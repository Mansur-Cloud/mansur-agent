package backup

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

// Dump commands run INSIDE the database container through `docker exec` and read the
// credentials from the container's own environment. The agent never handles DB passwords.
var dumpScripts = map[string]string{
	// custom format: compressed, restorable table by table (tech doc 5.2)
	protocol.SourcePostgres: `pg_dump -U "${MANSUR_PG_USER:-${POSTGRES_USER:-postgres}}" -Fc "${MANSUR_PG_DB:-${POSTGRES_DB:-${POSTGRES_USER:-postgres}}}"`,
	protocol.SourceMySQL: `if command -v mariadb-dump >/dev/null; then D=mariadb-dump; else D=mysqldump; fi; ` +
		`P="${MYSQL_ROOT_PASSWORD:-$MARIADB_ROOT_PASSWORD}"; ` +
		`exec $D --single-transaction --routines --events --all-databases -uroot ${P:+-p"$P"}`,
	protocol.SourceMongo: `if [ -n "$MONGO_INITDB_ROOT_USERNAME" ]; then ` +
		`exec mongodump --archive --gzip -u "$MONGO_INITDB_ROOT_USERNAME" -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin; ` +
		`else exec mongodump --archive --gzip; fi`,
	// SAVE is synchronous: the RDB file is consistent when it returns
	// stdin carries two lines from Dump: the --requirepass value and the .conf path found by
	// docker inspect (never on a command line, so not visible in ps). Then REDIS_PASSWORD
	// (bitnami, many compose files), then requirepass from the .conf. redis-cli exits 0 on
	// error replies, so PING is checked explicitly; a wrong path gave "cat: Is a directory".
	protocol.SourceRedis: `IFS= read -r P || true; IFS= read -r C || true; P="${P:-${REDIS_PASSWORD:-}}"; ` +
		`if [ -z "$P" ] && [ -n "$C" ] && [ -r "$C" ]; then P=$(sed -n 's/^[[:space:]]*requirepass[[:space:]][[:space:]]*//p' "$C" | tail -1 | tr -d '"'); fi; ` +
		`if [ -n "$P" ]; then export REDISCLI_AUTH="$P"; fi; ` +
		`o=$(redis-cli --no-auth-warning PING 2>&1); ` +
		`if [ "$o" != PONG ]; then echo "Redis не отвечает на PING (нужен пароль?): $o" >&2; exit 1; fi; ` +
		`redis-cli --no-auth-warning SAVE >/dev/null; ` +
		`d=$(redis-cli --no-auth-warning CONFIG GET dir 2>/dev/null | sed -n 2p); f=$(redis-cli --no-auth-warning CONFIG GET dbfilename 2>/dev/null | sed -n 2p); ` +
		`[ -n "$d" ] || d=/data; [ -n "$f" ] || f=dump.rdb; ` +
		`if [ ! -f "$d/$f" ]; then echo "Не нашли файл дампа Redis: $d/$f" >&2; exit 1; fi; ` +
		`cat "$d/$f"`,
}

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
	script, ok := dumpScripts[s.Kind]
	if !ok {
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
	args := []string{"exec"}
	if s.Kind == protocol.SourcePostgres {
		if s.User != "" {
			args = append(args, "-e", "MANSUR_PG_USER="+s.User)
		}
		if s.Database != "" {
			args = append(args, "-e", "MANSUR_PG_DB="+s.Database)
		}
	}
	var stdin string
	if s.Kind == protocol.SourceRedis {
		args = append(args, "-i")
		if c, err := docker.Inspect(ctx, s.Container); err == nil {
			pass, conf := docker.RedisAuth(c.Args)
			stdin = pass + "\n" + conf + "\n"
		}
	}
	args = append(args, s.Container, "sh", "-c", script)
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdin = strings.NewReader(stdin)
	var errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = f, &errb
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %s", err, sys.Tail(strings.TrimSpace(errb.String()), 400))
	}
	if st, err := f.Stat(); err == nil && st.Size() == 0 {
		return fmt.Errorf("пустой дамп")
	}
	return nil
}
