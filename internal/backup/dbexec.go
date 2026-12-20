package backup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
	"github.com/Mansur-Cloud/mansur-agent/internal/state"
	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

// How the agent gets into a database that runs in a container.
//
// Everything runs INSIDE the container through `docker exec`, with the container's own
// client, and the login is found there. The order is the same for every database:
//  1. a login the owner gave for this container (`mansur db-login`, kept in /etc/mansur/db,
//     never sent anywhere: ADR-019);
//  2. what the server itself was started with (redis-server --requirepass, its .conf);
//  3. the image conventions in loginVars below, each also as NAME_FILE (docker secrets);
//  4. a connection without a password (local trust, peer, a server without auth).
//
// Where the server listens is asked of the server or found on disk (sockets), not assumed.
// Passwords never appear on a command line of the host: they go in the exec environment
// (`docker exec -e NAME` takes the value from ours) or on stdin.

// loginVars: the image conventions, tried in this order. A new image = one line.
var loginVars = map[string]struct{ user, pass []string }{
	// official image; bitnami
	protocol.SourcePostgres: {user: []string{"POSTGRES_USER", "POSTGRESQL_USERNAME", "POSTGRESQL_USER"}, pass: []string{"POSTGRES_PASSWORD", "POSTGRESQL_PASSWORD"}},
	// root of the official mysql, mariadb and bitnami images
	protocol.SourceMySQL: {user: nil, pass: []string{"MYSQL_ROOT_PASSWORD", "MARIADB_ROOT_PASSWORD"}},
	// official image; bitnami
	protocol.SourceMongo: {user: []string{"MONGO_INITDB_ROOT_USERNAME", "MONGODB_ROOT_USER"}, pass: []string{"MONGO_INITDB_ROOT_PASSWORD", "MONGODB_ROOT_PASSWORD"}},
	// bitnami and many compose files
	protocol.SourceRedis: {user: nil, pass: []string{"REDIS_PASSWORD", "VALKEY_PASSWORD", "KEYDB_PASSWORD"}},
}

// mysqlAppLogin: with a random root password (MYSQL_RANDOM_ROOT_PASSWORD: WordPress, Ghost)
// the app's own user dumps its own database.
var mysqlAppLogin = struct{ user, pass, db []string }{
	user: []string{"MYSQL_USER", "MARIADB_USER"}, pass: []string{"MYSQL_PASSWORD", "MARIADB_PASSWORD"}, db: []string{"MYSQL_DATABASE", "MARIADB_DATABASE"},
}

// sh fragments shared by the scripts below.
const (
	// first VAR...: the first non-empty of the variables, or of their NAME_FILE files
	shFirst = `first() { for v in "$@"; do eval "x=\${$v:-}"; if [ -z "$x" ]; then eval "f=\${${v}_FILE:-}"; ` +
		`if [ -n "$f" ] && [ -r "$f" ]; then x=$(cat "$f"); fi; fi; if [ -n "$x" ]; then printf '%s' "$x"; return; fi; done; }; `
	// socks NAME-PATTERN: unix sockets with that name where servers put them
	shSocks = `socks() { find /run /var/run /tmp /var/opt /opt /data -maxdepth 4 -type s -name "$1" 2>/dev/null; }; `
)

func words(vars []string) string { return strings.Join(vars, " ") }

// connect scripts end with a connected client, as shell variables and functions the action uses.
var connect = map[string]string{
	// $U user, $D default database, PGHOST/PGPORT/PGPASSWORD exported. The socket gives the
	// directory and the port ("postgres -p 5433", bitnami's /tmp, GitLab's /var/opt/gitlab).
	protocol.SourcePostgres: shFirst + shSocks +
		`U="${MANSUR_DB_USER:-${MANSUR_PG_USER:-$(first ` + words(loginVars[protocol.SourcePostgres].user) + `)}}"; U="${U:-postgres}"; ` +
		`D="$(first POSTGRES_DB POSTGRESQL_DATABASE)"; D="${MANSUR_PG_DB:-${D:-$U}}"; ` +
		`PW="${MANSUR_DB_PASSWORD:-$(first ` + words(loginVars[protocol.SourcePostgres].pass) + `)}"; ` +
		`if [ -n "$PW" ] && [ -z "${PGPASSWORD:-}" ]; then export PGPASSWORD="$PW"; fi; ` +
		`s=$(socks '.s.PGSQL.*' | head -1); if [ -n "$s" ]; then export PGHOST="${s%/.s.PGSQL.*}" PGPORT="${s##*.}"; fi; `,

	// $C client, $DUMP dump tool, $U/$P login, "$@" what to dump. root first, then the app's
	// own user limited to its database (--no-tablespaces: MySQL 8 wants PROCESS otherwise).
	protocol.SourceMySQL: shFirst + shSocks +
		`if command -v mariadb-dump >/dev/null; then DUMP=mariadb-dump; C=mariadb; else DUMP=mysqldump; C=mysql; fi; ` +
		// MYSQL_PWD, not -p: a process inside a container is in the host's ps with its arguments
		`ok() { MYSQL_PWD="$2" $C ${SO:+--socket="$SO"} -u"$1" -e 'select 1' >/dev/null 2>&1; }; ` +
		`SO=; o=$($C -uroot -e 'select 1' 2>&1); case "$o" in *"Can't connect"*) SO=$(socks '*.sock' | head -1);; esac; ` +
		`U=; set -- --all-databases; ` +
		`if [ -n "${MANSUR_DB_USER:-}" ] && ok "$MANSUR_DB_USER" "${MANSUR_DB_PASSWORD:-}"; then U=$MANSUR_DB_USER; P=${MANSUR_DB_PASSWORD:-}; ` +
		`else P=$(first ` + words(loginVars[protocol.SourceMySQL].pass) + `); if ok root "$P"; then U=root; ` +
		`else AU=$(first ` + words(mysqlAppLogin.user) + `); AP=$(first ` + words(mysqlAppLogin.pass) + `); DB=$(first ` + words(mysqlAppLogin.db) + `); ` +
		`if [ -n "$AU" ] && [ -n "$DB" ] && ok "$AU" "$AP"; then U=$AU; P=$AP; set -- --no-tablespaces --databases "$DB"; fi; fi; fi; ` +
		`if [ -z "$U" ]; then echo "MySQL не пустил ни под одним логином: пробовали root (MYSQL_ROOT_PASSWORD, MARIADB_ROOT_PASSWORD) и MYSQL_USER. $o" >&2; exit 3; fi; ` +
		`export MYSQL_PWD="$P"; my() { $C ${SO:+--socket="$SO"} -u"$U" "$@"; }; `,

	// $M shell, "$@" login and port. mongod makes /tmp/mongodb-<port>.sock; its name gives the port.
	protocol.SourceMongo: shFirst +
		`U="${MANSUR_DB_USER:-$(first ` + words(loginVars[protocol.SourceMongo].user) + `)}"; ` +
		`P="${MANSUR_DB_PASSWORD:-$(first ` + words(loginVars[protocol.SourceMongo].pass) + `)}"; ` +
		`if [ -n "$P" ] && [ -z "$U" ]; then U=root; fi; ` +
		`if command -v mongosh >/dev/null; then M=mongosh; else M=mongo; fi; ` +
		`set --; s=$(ls /tmp/mongodb-*.sock 2>/dev/null | head -1); if [ -n "$s" ]; then p=${s#/tmp/mongodb-}; set -- --port "${p%.sock}"; fi; ` +
		`if [ -n "$U" ]; then set -- "$@" -u "$U" -p "$P" --authenticationDatabase admin; fi; `,

	// r: the client connected. stdin carries what docker inspect shows the server was started
	// with (--requirepass, .conf, --port, --unixsocket): never on a command line. redis-cli
	// exits 0 on error replies, so PING is checked explicitly.
	protocol.SourceRedis: shFirst + shSocks +
		`IFS= read -r P || true; IFS= read -r C || true; IFS= read -r PT || true; IFS= read -r S || true; ` +
		`P="${MANSUR_DB_PASSWORD:-${P:-$(first ` + words(loginVars[protocol.SourceRedis].pass) + `)}}"; ` +
		`cf() { sed -n "s/^[[:space:]]*$1[[:space:]][[:space:]]*//p" "$C" | tail -1 | tr -d '"\r'; }; ` +
		`if [ -n "$C" ] && [ -r "$C" ]; then [ -n "$P" ] || P=$(cf requirepass); [ -n "$PT" ] || PT=$(cf port); [ -n "$S" ] || S=$(cf unixsocket); fi; ` +
		`if [ -n "$P" ]; then export REDISCLI_AUTH="$P"; fi; ` +
		`if command -v redis-cli >/dev/null; then R=redis-cli; elif command -v valkey-cli >/dev/null; then R=valkey-cli; else R=keydb-cli; fi; ` +
		`[ "$PT" != 0 ] || PT=; ` +
		// an ACL user from `mansur db-login` (Redis 6+), when the default user is off
		`RU="${MANSUR_DB_USER:-}"; ` +
		`r() { if [ -n "$S" ]; then $R --no-auth-warning ${RU:+--user "$RU"} -s "$S" "$@"; else $R --no-auth-warning ${RU:+--user "$RU"} ${PT:+-p "$PT"} "$@"; fi; }; ` +
		`o=$(r PING 2>&1); ` +
		// TCP off and no socket named (remnawave: "--port 0 --unixsocket ..."): every socket there is
		`if [ "$o" != PONG ] && [ -z "$S" ]; then for s in $(socks '*'); do ` +
		`S=$s; o2=$(r PING 2>&1); if [ "$o2" = PONG ]; then o=PONG; break; fi; ` +
		`case "$o2" in *NOAUTH*|*WRONGPASS*|*uthentication*) o=$o2; break;; esac; S=; done; fi; ` +
		// a password in a variable of the compose file's own naming (sh -c '... --requirepass "$REDIS_PASS"')
		`case "$o" in *NOAUTH*|*uthentication*) if [ -z "$P" ]; then for v in $(env | sed -n 's/^\([A-Za-z0-9_]*PASS[A-Za-z0-9_]*\)=.*/\1/p'); do ` +
		`eval "x=\${$v}"; [ -n "$x" ] || continue; if [ "$(export REDISCLI_AUTH="$x"; r PING 2>&1)" = PONG ]; then export REDISCLI_AUTH="$x"; P=$x; o=PONG; break; fi; done; fi;; esac; ` +
		`if [ "$o" != PONG ]; then W="${S:-127.0.0.1:${PT:-6379}}"; case "$o" in ` +
		`*NOAUTH*|*WRONGPASS*|*uthentication*|*"invalid password"*) if [ -n "$P" ]; then echo "Redis ($W) не принял пароль: $o" >&2; ` +
		`else echo "Redis ($W) требует пароль, а мы его не нашли: ни в --requirepass, ни в переменных контейнера, ни в requirepass конфига" >&2; fi; exit 3;; ` +
		`*) echo "Redis не отвечает на PING ($W): $o" >&2;; esac; exit 1; fi; `,
}

// Actions run after connect.
var dumpAction = map[string]string{
	// custom format: compressed, restorable table by table (tech doc 5.2)
	protocol.SourcePostgres: `exec pg_dump -U "$U" -Fc "$D"`,
	protocol.SourceMySQL:    `exec $DUMP ${SO:+--socket="$SO"} --single-transaction --routines --events -u"$U" "$@"`,
	protocol.SourceMongo:    `exec mongodump --archive --gzip "$@"`,
	// SAVE is synchronous: the RDB file is consistent when it returns
	protocol.SourceRedis: `r SAVE >/dev/null; ` +
		`d=$(r CONFIG GET dir 2>/dev/null | sed -n 2p); f=$(r CONFIG GET dbfilename 2>/dev/null | sed -n 2p); ` +
		`[ -n "$d" ] || d=/data; [ -n "$f" ] || f=dump.rdb; ` +
		`if [ ! -f "$d/$f" ]; then echo "Не нашли файл дампа Redis: $d/$f" >&2; exit 1; fi; ` +
		`cat "$d/$f"`,
}

// dataDirAction prints where the server keeps its files, as the server itself says. Postgres
// tells only a superuser; then PGDATA, which every image sets.
var dataDirAction = map[string]string{
	protocol.SourcePostgres: `d=$(psql -U "$U" -d "$D" -Atc 'show data_directory' 2>/dev/null); echo "${d:-${PGDATA:-}}"`,
	protocol.SourceMySQL:    `my -N -e 'select @@datadir'`,
	protocol.SourceMongo:    `$M --quiet "$@" --eval 'var o=db.adminCommand({getCmdLineOpts:1}); print((o.parsed&&o.parsed.storage&&o.parsed.storage.dbPath)||"/data/db")'`,
	protocol.SourceRedis:    `r CONFIG GET dir | sed -n 2p`,
}

// pingAction succeeds when the login works (`mansur db-login` checks it right away).
// MySQL and Redis connect scripts check the login themselves.
var pingAction = map[string]string{
	protocol.SourcePostgres: `psql -U "$U" -d "$D" -Atc 'select 1' >/dev/null`,
	protocol.SourceMySQL:    `true`,
	protocol.SourceMongo:    `$M --quiet "$@" --eval 'db.runCommand({ping:1}).ok' >/dev/null`,
	protocol.SourceRedis:    `true`,
}

// CheckLogin tries the databases of a container with the login they would get now.
func CheckLogin(ctx context.Context, container string) (kinds []string, err error) {
	c, err := docker.Inspect(ctx, container)
	if err != nil {
		return nil, err
	}
	kinds, _ = containerKinds(ctx, c)
	if len(kinds) == 0 {
		return nil, errors.New("в контейнере " + container + " не нашли PostgreSQL, MySQL/MariaDB, MongoDB или Redis")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for _, k := range kinds {
		if err := dbExec(ctx, protocol.Source{Kind: k, Container: container}, pingAction[k], io.Discard); err != nil {
			return kinds, err
		}
	}
	return kinds, nil
}

// errAuth: no login worked (exit 3 from connect). The alert then says how to give one.
var errAuth = errors.New("нет доступа")

// dbExec runs connect + action for a database in a container.
func dbExec(ctx context.Context, s protocol.Source, action string, stdout io.Writer) error {
	script := connect[s.Kind]
	if script == "" {
		return errors.New("неизвестный тип базы " + s.Kind)
	}
	args := []string{"exec", "-i"}
	env := os.Environ()
	if s.User != "" {
		env = append(env, "MANSUR_PG_USER="+s.User)
		args = append(args, "-e", "MANSUR_PG_USER")
	}
	if s.Database != "" {
		env = append(env, "MANSUR_PG_DB="+s.Database)
		args = append(args, "-e", "MANSUR_PG_DB")
	}
	if u, p, ok := state.DBLogin(s.Container); ok {
		// `-e NAME` without a value: docker takes it from our environment, so the password
		// is not on a command line that `ps` shows
		env = append(env, "MANSUR_DB_USER="+u, "MANSUR_DB_PASSWORD="+p)
		args = append(args, "-e", "MANSUR_DB_USER", "-e", "MANSUR_DB_PASSWORD")
	}
	var stdin string
	if s.Kind == protocol.SourceRedis {
		if c, err := docker.Inspect(ctx, s.Container); err == nil {
			rc := docker.RedisArgs(c.Args)
			stdin = rc.Pass + "\n" + rc.Conf + "\n" + rc.Port + "\n" + rc.Socket + "\n"
		}
	}
	args = append(args, s.Container, "sh", "-c", script+action)
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = env
	cmd.Stdin = strings.NewReader(stdin)
	var errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = stdout, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 3 || looksLikeAuth(msg) {
			return authError(s, msg)
		}
		// the script's own message is the useful part; "exit status 1" only adds noise
		if msg != "" {
			return errors.New(sys.Tail(msg, 400))
		}
		return err
	}
	return nil
}

func looksLikeAuth(msg string) bool {
	for _, w := range []string{"Access denied", "password authentication failed", "fe_sendauth", "Authentication failed", "requires authentication", "NOAUTH", "WRONGPASS"} {
		if strings.Contains(msg, w) {
			return true
		}
	}
	return false
}

func authError(s protocol.Source, msg string) error {
	return errors.Join(errAuth, errors.New(sys.Tail(msg, 300)+
		". Если пароль задан не через переменные контейнера, укажите логин на сервере: sudo mansur db-login "+s.Container))
}

// dataDir asks a dumped database where its files are and returns those host paths: the
// dump holds the data, and a live database copied file by file is not consistent.
// Marzban keeps MySQL in /var/lib/marzban/mysql, inside the folder backed up for the panel;
// every compose project with ./pgdata sent its raw database along with the dump (2026-12-20).
func dataDir(ctx context.Context, s protocol.Source) []string {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var out bytes.Buffer
	if err := dbExec(ctx, s, dataDirAction[s.Kind], &out); err != nil {
		return nil
	}
	dir := filepath.Clean(strings.TrimSpace(out.String()))
	if !filepath.IsAbs(dir) || dir == "/" {
		return nil
	}
	c, err := docker.Inspect(ctx, s.Container)
	if err != nil {
		return nil
	}
	return hostPaths(c.Mounts, dir)
}

// hostPaths maps a path inside a container to where it lies on the host.
func hostPaths(mounts []docker.Mount, inside string) []string {
	var out []string
	for _, m := range mounts {
		if m.Source == "" || (m.Type != "bind" && m.Type != "volume") {
			continue
		}
		switch {
		case inside == m.Destination:
			out = append(out, m.Source)
		case strings.HasPrefix(inside, m.Destination+"/"): // the data dir is inside the mount (postgres 18: /var/lib/postgresql/18/docker)
			out = append(out, filepath.Join(m.Source, strings.TrimPrefix(inside, m.Destination)))
		case strings.HasPrefix(m.Destination, inside+"/"): // a mount inside the data dir
			out = append(out, m.Source)
		}
	}
	return out
}
