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

// rf prints a secret file (POSTGRES_PASSWORD_FILE and the like) if it is readable.
const rf = `rf() { if [ -n "$1" ] && [ -r "$1" ]; then cat "$1"; fi; }; `

// pgEnv prepares psql/pg_dump inside a Postgres container: $U is the user, $D the default
// database. The official image trusts local connections, but not every image does:
// supabase/postgres, POSTGRES_INITDB_ARGS=--auth-local=scram-sha-256 and bitnami want the
// password, so PGPASSWORD is set from the container's own environment. Bitnami names its
// variables POSTGRESQL_* and keeps the socket in /tmp. The socket also gives the port when
// the server runs with "postgres -p 5433".
const pgEnv = rf + `U="${MANSUR_PG_USER:-${POSTGRES_USER:-${POSTGRESQL_USERNAME:-${POSTGRESQL_USER:-postgres}}}}"; ` +
	`D="${POSTGRES_DB:-${POSTGRESQL_DATABASE:-$U}}"; ` +
	`PW="${POSTGRES_PASSWORD:-${POSTGRESQL_PASSWORD:-}}"; [ -n "$PW" ] || PW=$(rf "${POSTGRES_PASSWORD_FILE:-${POSTGRESQL_PASSWORD_FILE:-}}"); ` +
	`if [ -n "$PW" ] && [ -z "${PGPASSWORD:-}" ]; then export PGPASSWORD="$PW"; fi; ` +
	`for s in /var/run/postgresql/.s.PGSQL.* /run/postgresql/.s.PGSQL.* /tmp/.s.PGSQL.* /opt/bitnami/postgresql/tmp/.s.PGSQL.*; do ` +
	`if [ -S "$s" ]; then export PGHOST="${s%/.s.PGSQL.*}" PGPORT="${s##*.}"; break; fi; done; `

// Dump commands run INSIDE the database container through `docker exec` and read the
// credentials from the container's own environment. The agent never handles DB passwords.
var dumpScripts = map[string]string{
	// custom format: compressed, restorable table by table (tech doc 5.2)
	protocol.SourcePostgres: pgEnv + `exec pg_dump -U "$U" -Fc "${MANSUR_PG_DB:-$D}"`,
	// root first; with a random root password (MYSQL_RANDOM_ROOT_PASSWORD, Ghost and many
	// compose files) the app's own user dumps its own database. --no-tablespaces: MySQL 8
	// asks for the PROCESS privilege otherwise. Passwords can come from *_FILE (docker secrets).
	protocol.SourceMySQL: rf + `if command -v mariadb-dump >/dev/null; then D=mariadb-dump; C=mariadb; else D=mysqldump; C=mysql; fi; ` +
		`P="${MYSQL_ROOT_PASSWORD:-${MARIADB_ROOT_PASSWORD:-}}"; [ -n "$P" ] || P=$(rf "${MYSQL_ROOT_PASSWORD_FILE:-${MARIADB_ROOT_PASSWORD_FILE:-}}"); ` +
		`U=root; set -- --all-databases; ` +
		`if ! $C -uroot ${P:+-p"$P"} -e 'select 1' >/dev/null 2>&1; then ` +
		`AU="${MYSQL_USER:-${MARIADB_USER:-}}"; AP="${MYSQL_PASSWORD:-${MARIADB_PASSWORD:-}}"; [ -n "$AP" ] || AP=$(rf "${MYSQL_PASSWORD_FILE:-${MARIADB_PASSWORD_FILE:-}}"); ` +
		`DB="${MYSQL_DATABASE:-${MARIADB_DATABASE:-}}"; ` +
		`if [ -n "$AU" ] && [ -n "$DB" ]; then U=$AU; P=$AP; set -- --no-tablespaces --databases "$DB"; fi; fi; ` +
		`exec $D --single-transaction --routines --events -u"$U" ${P:+-p"$P"} "$@"`,
	// MONGODB_ROOT_*: bitnami (its root user is "root" unless MONGODB_ROOT_USER says otherwise)
	protocol.SourceMongo: rf + `U="${MONGO_INITDB_ROOT_USERNAME:-${MONGODB_ROOT_USER:-}}"; P="${MONGO_INITDB_ROOT_PASSWORD:-${MONGODB_ROOT_PASSWORD:-}}"; ` +
		`[ -n "$U" ] || U=$(rf "${MONGO_INITDB_ROOT_USERNAME_FILE:-}"); [ -n "$P" ] || P=$(rf "${MONGO_INITDB_ROOT_PASSWORD_FILE:-}"); ` +
		`if [ -n "$P" ] && [ -z "$U" ]; then U=root; fi; ` +
		`if [ -n "$U" ]; then exec mongodump --archive --gzip -u "$U" -p "$P" --authenticationDatabase admin; ` +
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
		// a password passed through a variable of the compose file's own naming
		// (sh -c 'redis-server --requirepass "$REDIS_PASS"'): try the container's *PASS* variables
		`case "$o" in *NOAUTH*|*uthentication*) if [ -z "$P" ]; then for v in $(env | sed -n 's/^\([A-Za-z0-9_]*PASS[A-Za-z0-9_]*\)=.*/\1/p'); do ` +
		`eval "x=\${$v}"; [ -n "$x" ] || continue; if [ "$(export REDISCLI_AUTH="$x"; r PING 2>&1)" = PONG ]; then export REDISCLI_AUTH="$x"; P=$x; o=PONG; break; fi; done; fi;; esac; ` +
		`if [ "$o" != PONG ]; then W="${S:-127.0.0.1:${PT:-6379}}"; case "$o" in ` +
		`*NOAUTH*|*WRONGPASS*|*uthentication*|*"invalid password"*) if [ -n "$P" ]; then echo "Redis ($W) не принял пароль: $o" >&2; ` +
		`else echo "Redis ($W) требует пароль, а мы его не нашли: ни в --requirepass, ни в переменных контейнера с PASS в имени, ни в requirepass конфига" >&2; fi;; ` +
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

// dataDirMounts: where each database keeps its files inside the container.
var dataDirMounts = map[string][]string{
	protocol.SourcePostgres: {"/var/lib/postgresql", "/bitnami/postgresql", "/home/postgres/pgdata"},
	protocol.SourceMySQL:    {"/var/lib/mysql", "/bitnami/mysql", "/bitnami/mariadb"},
	protocol.SourceMongo:    {"/data/db", "/data/configdb", "/bitnami/mongodb"},
	protocol.SourceRedis:    {"/data", "/bitnami/redis", "/bitnami/valkey"},
}

// dataDirs returns the host paths of a dumped database's own files. They are excluded from
// the file backup: the dump already holds the data, and a live database copied file by file
// is not consistent. Marzban keeps MySQL in /var/lib/marzban/mysql, inside the folder that
// is backed up for the panel, and every compose project with "./pgdata:/var/lib/postgresql/data"
// sent its raw database along with the dump (2026-12-20).
func dataDirs(ctx context.Context, container, kind string) []string {
	c, err := docker.Inspect(ctx, container)
	if err != nil {
		return nil
	}
	dirs := dataDirMounts[kind]
	if pgdata := c.EnvVar("PGDATA"); pgdata != "" && kind == protocol.SourcePostgres {
		dirs = append(dirs, pgdata)
	}
	var out []string
	for _, m := range c.Mounts {
		if m.Source == "" || (m.Type != "bind" && m.Type != "volume") {
			continue
		}
		for _, d := range dirs {
			if m.Destination == d || strings.HasPrefix(m.Destination, d+"/") || strings.HasPrefix(d, m.Destination+"/") {
				out = append(out, m.Source)
				break
			}
		}
	}
	return out
}
