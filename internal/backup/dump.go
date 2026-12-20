package backup

import (
	"bytes"
	"context"
	"errors"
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
	// SAVE is synchronous: the RDB file is consistent when it returns.
	// stdin carries four lines from Dump, found by docker inspect (never on a command line, so
	// not visible in ps): --requirepass, the .conf path, --port and --unixsocket. Then
	// REDIS_PASSWORD (bitnami, many compose files), then requirepass/port/unixsocket from the
	// .conf. With TCP off and no socket named (remnawave runs valkey with "--port 0
	// --unixsocket ..."), sockets in the usual places are tried. redis-cli exits 0 on error
	// replies, so PING is checked explicitly; a wrong path gave "cat: Is a directory".
	protocol.SourceRedis: `IFS= read -r P || true; IFS= read -r C || true; IFS= read -r PT || true; IFS= read -r S || true; ` +
		`P="${P:-${REDIS_PASSWORD:-}}"; ` +
		`cf() { sed -n "s/^[[:space:]]*$1[[:space:]][[:space:]]*//p" "$C" | tail -1 | tr -d '"\r'; }; ` +
		`if [ -n "$C" ] && [ -r "$C" ]; then [ -n "$P" ] || P=$(cf requirepass); [ -n "$PT" ] || PT=$(cf port); [ -n "$S" ] || S=$(cf unixsocket); fi; ` +
		`if [ -n "$P" ]; then export REDISCLI_AUTH="$P"; fi; ` +
		`if command -v redis-cli >/dev/null; then R=redis-cli; elif command -v valkey-cli >/dev/null; then R=valkey-cli; else R=keydb-cli; fi; ` +
		`[ "$PT" != 0 ] || PT=; ` +
		`r() { if [ -n "$S" ]; then $R --no-auth-warning -s "$S" "$@"; else $R --no-auth-warning ${PT:+-p "$PT"} "$@"; fi; }; ` +
		`o=$(r PING 2>&1); ` +
		`if [ "$o" != PONG ] && [ -z "$S" ]; then for s in /var/run/*/*.sock /run/*/*.sock /var/run/*.sock /run/*.sock /tmp/*.sock /data/*.sock; do ` +
		`[ -S "$s" ] || continue; S=$s; o2=$(r PING 2>&1); if [ "$o2" = PONG ]; then o=PONG; break; fi; ` +
		`case "$o2" in *NOAUTH*|*WRONGPASS*|*uthentication*) o=$o2; break;; esac; S=; done; fi; ` +
		`if [ "$o" != PONG ]; then W="${S:-127.0.0.1:${PT:-6379}}"; case "$o" in ` +
		`*NOAUTH*|*WRONGPASS*|*uthentication*|*"invalid password"*) if [ -n "$P" ]; then echo "Redis ($W) не принял пароль: $o" >&2; ` +
		`else echo "Redis ($W) требует пароль, а мы его не нашли: ни --requirepass, ни REDIS_PASSWORD, ни requirepass в конфиге" >&2; fi;; ` +
		`*) echo "Redis не отвечает на PING ($W): $o" >&2;; esac; exit 1; fi; ` +
		`r SAVE >/dev/null; ` +
		`d=$(r CONFIG GET dir 2>/dev/null | sed -n 2p); f=$(r CONFIG GET dbfilename 2>/dev/null | sed -n 2p); ` +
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
			rc := docker.RedisArgs(c.Args)
			stdin = rc.Pass + "\n" + rc.Conf + "\n" + rc.Port + "\n" + rc.Socket + "\n"
		}
	}
	args = append(args, s.Container, "sh", "-c", script)
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdin = strings.NewReader(stdin)
	var errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = f, &errb
	if err := cmd.Run(); err != nil {
		// the script's own message is the useful part; "exit status 1" only adds noise to the alert
		if msg := strings.TrimSpace(errb.String()); msg != "" {
			return errors.New(sys.Tail(msg, 400))
		}
		return err
	}
	if st, err := f.Stat(); err == nil && st.Size() == 0 {
		return fmt.Errorf("пустой дамп")
	}
	return nil
}

var kindNames = map[string]string{
	protocol.SourcePostgres: "PostgreSQL",
	protocol.SourceMySQL:    "MySQL",
	protocol.SourceMongo:    "MongoDB",
	protocol.SourceRedis:    "Redis",
}

// sourceLabel names a database for the owner in an alert: "Redis в контейнере remnawave-redis"
// instead of the key "redis:remnawave-redis/".
func sourceLabel(s protocol.Source) string {
	name := kindNames[s.Kind]
	if name == "" {
		return s.Key()
	}
	switch {
	case s.Container != "":
		name += " в контейнере " + s.Container
	case s.Port != 0:
		name += fmt.Sprintf(" на порту %d", s.Port)
	}
	if s.Database != "" {
		name += ", база " + s.Database
	}
	return name
}
