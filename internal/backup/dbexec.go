package backup

import (
	"bytes"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
	"github.com/Mansur-Cloud/mansur-agent/internal/state"
	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

// How the agent gets into a database, wherever it runs (instance.go finds it).
//
// Every script runs next to the server: `nsenter` into the namespaces of its process, so it
// sees the server's own files, sockets and client tools of the same version. On the host
// that is the host itself; in a container of any runtime it is the container. Postgres
// scripts run as the server's own user (peer authentication on the host), the rest as root
// (MariaDB's unix_socket login of root on Debian). The login is found the same way everywhere:
//  1. a login the owner gave with `mansur db-login` (kept in /etc/mansur/db, never sent anywhere);
//  2. what the server itself was started with (redis-server --requirepass, its .conf);
//  3. the conventions in loginVars below, each also as NAME_FILE (docker secrets);
//  4. what the system already set up for root: /root/.my.cnf, /etc/mysql/debian.cnf;
//  5. a connection without a password (local trust, peer, a server without auth).
//
// Where the server listens comes from its own sockets (MANSUR_SOCKET, MANSUR_PORT), not
// from defaults. Passwords never appear on a command line: they go in the environment or
// on stdin.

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
	// the image's own library path, for its own tools (execEnv)
	shEnv = `if [ -n "${MANSUR_LD_LIBRARY_PATH:-}" ]; then export LD_LIBRARY_PATH="$MANSUR_LD_LIBRARY_PATH"; fi; `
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
		`s="${MANSUR_SOCKET:-}"; [ -n "$s" ] || [ -n "${MANSUR_PORT:-}" ] || s=$(socks '.s.PGSQL.*' | head -1); ` +
		`if [ -n "$s" ]; then export PGHOST="${s%/.s.PGSQL.*}" PGPORT="${s##*.}"; elif [ -n "${MANSUR_PORT:-}" ]; then export PGHOST=127.0.0.1 PGPORT="$MANSUR_PORT"; fi; ` +
		// peer on the socket lets in only the user of the same name: with a password, TCP
		`if [ -n "${PGPASSWORD:-}" ] && [ -n "${MANSUR_PORT:-}" ] && ! psql -U "$U" -d "$D" -Atc 'select 1' >/dev/null 2>&1; then export PGHOST=127.0.0.1 PGPORT="$MANSUR_PORT"; fi; `,

	// $C client, $DUMP dump tool, $A login options, "$@" what to dump. The app's own user
	// (random root password: WordPress, Ghost) dumps only its database (--no-tablespaces:
	// MySQL 8 wants PROCESS otherwise).
	protocol.SourceMySQL: shFirst + shSocks +
		`if command -v mariadb-dump >/dev/null; then DUMP=mariadb-dump; C=mariadb; else DUMP=mysqldump; C=mysql; fi; ` +
		`SO="${MANSUR_SOCKET:-}"; HP=; ` +
		`if [ -z "$SO" ]; then if [ -n "${MANSUR_PORT:-}" ]; then HP="-h127.0.0.1 -P$MANSUR_PORT"; ` +
		`else o=$($C -uroot -e 'select 1' 2>&1); case "$o" in *"Can't connect"*) SO=$(socks '*.sock' | grep -v mysqlx | head -1);; esac; fi; fi; ` +
		// option files first on the command line; MYSQL_PWD, not -p: ps shows arguments
		`ok() { $C "$@" ${SO:+--socket="$SO"} $HP -e 'select 1' >/dev/null 2>&1; }; ` +
		`unset MYSQL_PWD; A=; P=; set -- --all-databases; ` +
		`if [ -n "${MANSUR_DB_USER:-}" ] && MYSQL_PWD="${MANSUR_DB_PASSWORD:-}" ok -u"$MANSUR_DB_USER"; then A="-u$MANSUR_DB_USER"; P="${MANSUR_DB_PASSWORD:-}"; ` +
		`elif P=$(first ` + words(loginVars[protocol.SourceMySQL].pass) + `); [ -n "$P" ] && MYSQL_PWD="$P" ok -uroot; then A=-uroot; ` +
		// /root/.my.cnf, or root through the socket's own login (Debian, Ubuntu)
		`elif P=; ok; then A=; ` +
		`elif [ -r /etc/mysql/debian.cnf ] && ok --defaults-extra-file=/etc/mysql/debian.cnf; then A=--defaults-extra-file=/etc/mysql/debian.cnf; ` +
		`elif ok -uroot; then A=-uroot; ` +
		`else AU=$(first ` + words(mysqlAppLogin.user) + `); AP=$(first ` + words(mysqlAppLogin.pass) + `); DB=$(first ` + words(mysqlAppLogin.db) + `); ` +
		`if [ -n "$AU" ] && [ -n "$DB" ] && MYSQL_PWD="$AP" ok -u"$AU"; then A="-u$AU"; P=$AP; set -- --no-tablespaces --databases "$DB"; ` +
		`else echo "MySQL не пустил ни под одним логином: пробовали root (MYSQL_ROOT_PASSWORD, MARIADB_ROOT_PASSWORD, /root/.my.cnf, /etc/mysql/debian.cnf, сокет) и MYSQL_USER. ${o:-}" >&2; exit 3; fi; fi; ` +
		`if [ -n "$P" ]; then export MYSQL_PWD="$P"; fi; my() { $C $A ${SO:+--socket="$SO"} $HP "$@"; }; `,

	// $M shell, "$@" login and port. mongod makes /tmp/mongodb-<port>.sock; its name gives the port.
	protocol.SourceMongo: shFirst +
		`U="${MANSUR_DB_USER:-$(first ` + words(loginVars[protocol.SourceMongo].user) + `)}"; ` +
		`P="${MANSUR_DB_PASSWORD:-$(first ` + words(loginVars[protocol.SourceMongo].pass) + `)}"; ` +
		`if [ -n "$P" ] && [ -z "$U" ]; then U=root; fi; ` +
		`if command -v mongosh >/dev/null; then M=mongosh; else M=mongo; fi; ` +
		`set --; if [ -n "${MANSUR_PORT:-}" ]; then set -- --port "$MANSUR_PORT"; else s=$(ls /tmp/mongodb-*.sock 2>/dev/null | head -1); if [ -n "$s" ]; then p=${s#/tmp/mongodb-}; set -- --port "${p%.sock}"; fi; fi; ` +
		`if [ -n "$U" ]; then set -- "$@" -u "$U" -p "$P" --authenticationDatabase admin; fi; `,

	// r: the client connected. stdin carries what docker inspect shows the server was started
	// with (--requirepass, .conf, --port, --unixsocket): never on a command line. redis-cli
	// exits 0 on error replies, so PING is checked explicitly.
	protocol.SourceRedis: shFirst + shSocks +
		`IFS= read -r P || true; IFS= read -r C || true; IFS= read -r PT || true; IFS= read -r S || true; ` +
		`P="${MANSUR_DB_PASSWORD:-${P:-$(first ` + words(loginVars[protocol.SourceRedis].pass) + `)}}"; ` +
		`cf() { sed -n "s/^[[:space:]]*$1[[:space:]][[:space:]]*//p" "$C" | tail -1 | tr -d '"\r'; }; ` +
		`if [ -n "$C" ] && [ -r "$C" ]; then [ -n "$P" ] || P=$(cf requirepass); [ -n "$PT" ] || PT=$(cf port); [ -n "$S" ] || S=$(cf unixsocket); fi; ` +
		// where it really listens beats what its arguments say
		`[ -z "${MANSUR_SOCKET:-}" ] || S=$MANSUR_SOCKET; [ -z "${MANSUR_PORT:-}" ] || PT=$MANSUR_PORT; ` +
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
	protocol.SourceMySQL:    `exec $DUMP $A ${SO:+--socket="$SO"} $HP --single-transaction --routines --events "$@"`,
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

// versionAction prints the server's version; Redis also its flavour ("valkey 9.0.1").
var versionAction = map[string]string{
	protocol.SourcePostgres: `psql -U "$U" -d "$D" -Atc 'show server_version'`,
	protocol.SourceMySQL:    `my -N -e 'select version()'`,
	protocol.SourceMongo:    `$M --quiet "$@" --eval 'db.version()'`,
	protocol.SourceRedis:    `r INFO server | tr -d '\r' | awk -F: '/^valkey_version:/{v="valkey " $2} /^redis_version:/{r=$2} END{print (v != "" ? v : "redis " r)}'`,
}

// CheckLogin tries the servers a `mansur db-login` key names (a container, "mysql@3306")
// with the login they would get now.
func CheckLogin(ctx context.Context, key string) (kinds []string, err error) {
	insts, _ := findInstances(ctx)
	for _, in := range insts {
		if loginKey(in.source()) != key {
			continue
		}
		kinds = append(kinds, in.Kind)
		cctx, cancel := context.WithTimeout(ctx, time.Minute)
		err := instExec(cctx, in, in.source(), pingAction[in.Kind], io.Discard)
		cancel()
		if err != nil {
			return kinds, err
		}
	}
	if len(kinds) == 0 {
		return nil, errors.New("не нашли запущенную базу " + key + ": это имя контейнера или «тип@порт», как в сообщении об ошибке")
	}
	return kinds, nil
}

// LoginKeys names the running databases for `mansur db-login`.
func LoginKeys(ctx context.Context) []string {
	insts, _ := findInstances(ctx)
	var keys []string
	for _, in := range insts {
		if k := loginKey(in.source()); !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	return keys
}

// errAuth: no login worked (exit 3 from connect). The alert then says how to give one.
var errAuth = errors.New("нет доступа")

// dbExec runs connect + action for a planned database, wherever it runs now.
func dbExec(ctx context.Context, s protocol.Source, action string, stdout io.Writer) error {
	in, err := resolve(ctx, s)
	if err != nil {
		return err
	}
	return instExec(ctx, in, s, action, stdout)
}

// loginNames: every variable a login can come from; their NAME_FILE secrets are read here,
// as root, before the script runs as the server's user.
func loginNames() []string {
	var names []string
	for _, v := range loginVars {
		names = append(append(names, v.user...), v.pass...)
	}
	names = append(append(append(names, mysqlAppLogin.user...), mysqlAppLogin.pass...), mysqlAppLogin.db...)
	return append(names, "POSTGRES_DB", "POSTGRESQL_DATABASE")
}

const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// serverVar: the variables a script takes from the server's own environment, the logins and
// where Postgres keeps its data. Nothing else: the environment belongs to whoever started
// the process, and nsenter runs with it as root before it enters anything.
func serverVar(name string) bool {
	if strings.HasPrefix(name, "MANSUR_") {
		return false // ours, set below
	}
	base := strings.TrimSuffix(name, "_FILE")
	// any *PASS*: the Redis script looks for a compose file's own naming (REDIS_PASS, ...)
	return base == "PGDATA" || strings.Contains(base, "PASS") || slices.Contains(loginNames(), base)
}

// execEnv is the environment of a script: the logins from the server's own (serverVar), our
// login and where the server listens. A container's PATH finds its tools; on the host the
// tools come from the system's PATH, never from the process.
func execEnv(in instance, s protocol.Source) []string {
	path := defaultPath
	var env []string
	have := map[string]bool{}
	for _, e := range in.Env {
		k, v, _ := strings.Cut(e, "=")
		switch {
		case serverVar(k):
			env = append(env, e)
			have[k] = true
		case !in.container():
		case k == "PATH" && v != "":
			path = v
		case k == "HOME":
			env = append(env, e)
		case k == "LD_LIBRARY_PATH":
			env = append(env, "MANSUR_LD_LIBRARY_PATH="+v) // set by shEnv, inside the container only
		}
	}
	env = append(env, "PATH="+path)
	if !in.container() && in.trustedOwner() {
		env = append(env, "HOME=/root") // /root/.my.cnf
	}
	for _, name := range loginNames() {
		if have[name] || !in.container() && !in.trustedOwner() {
			continue // the script reads the file itself, with its own user's rights
		}
		if f := envValue(env, name+"_FILE"); f != "" {
			if b, err := readInside(in.PID, f); err == nil {
				env = append(env, name+"="+strings.TrimRight(string(b), "\r\n"))
			}
		}
	}
	if s.User != "" {
		env = append(env, "MANSUR_PG_USER="+s.User)
	}
	if s.Database != "" {
		env = append(env, "MANSUR_PG_DB="+s.Database)
	}
	if u, p, ok := state.DBLogin(loginKey(s)); ok {
		env = append(env, "MANSUR_DB_USER="+u, "MANSUR_DB_PASSWORD="+p)
	}
	if sock := socketFor(in.Kind, in.Sockets); sock != "" {
		env = append(env, "MANSUR_SOCKET="+sock)
	}
	if port := portFor(in.Kind, in.Ports); port != 0 {
		env = append(env, fmt.Sprintf("MANSUR_PORT=%d", port))
	}
	return env
}

// readInside reads a file of the server's own filesystem. A link that leads out of it is
// refused: resolved by the agent it would name a file of the host.
func readInside(pid int, path string) ([]byte, error) {
	root, err := os.OpenRoot(procPath(pid, "root"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(strings.TrimPrefix(filepath.Clean("/"+path), "/"))
}

func envValue(env []string, k string) string {
	for _, e := range env {
		if key, v, ok := strings.Cut(e, "="); ok && key == k {
			return v
		}
	}
	return ""
}

// socketFor picks the server's client socket among the ones it listens on (MySQL also
// listens for the X protocol, mysqlx.sock).
func socketFor(kind string, socks []string) string {
	for _, s := range socks {
		b := filepath.Base(s)
		switch kind {
		case protocol.SourcePostgres:
			if strings.HasPrefix(b, ".s.PGSQL.") {
				return s
			}
		case protocol.SourceMySQL:
			if !strings.Contains(b, "mysqlx") {
				return s
			}
		case protocol.SourceRedis:
			return s
		}
	}
	return ""
}

func portFor(kind string, ports []int) int {
	for _, p := range ports {
		if kind == protocol.SourceMySQL && p == 33060 { // the X protocol
			continue
		}
		return p
	}
	return 0
}

// redisConfigs: where distributions put the Redis config, when the unit does not say.
var redisConfigs = []string{"/etc/redis/redis.conf", "/etc/redis.conf", "/etc/valkey/valkey.conf", "/etc/keydb/keydb.conf"}

// instExec runs connect + action next to a running server.
func instExec(ctx context.Context, in instance, s protocol.Source, action string, stdout io.Writer) error {
	script := connect[in.Kind]
	if script == "" {
		return errors.New("неизвестный тип базы " + in.Kind)
	}
	var stdin string
	if in.Kind == protocol.SourceRedis {
		rc := docker.RedisArgs(in.Args)
		// images take extra server flags from a variable (valkey: VALKEY_EXTRA_FLAGS,
		// redis-stack: REDIS_ARGS): a --requirepass in any of them counts
		for _, kv := range in.Env {
			if rc.Pass != "" {
				break
			}
			if _, v, ok := strings.Cut(kv, "="); ok && strings.Contains(v, "--requirepass") {
				rc.Pass = docker.RedisArgs(strings.Fields(v)).Pass
			}
		}
		if rc.Conf == "" && !in.container() {
			for _, c := range redisConfigs {
				if sys.Exists(c) {
					rc.Conf = c
					break
				}
			}
		}
		stdin = rc.Pass + "\n" + rc.Conf + "\n" + rc.Port + "\n" + rc.Socket + "\n"
	}
	uid, gid := execUser(in)
	args := []string{"-t", strconv.Itoa(in.PID), "-m", "-u", "-i", "-n", "-p", "-r", "-w"}
	if !sameNS(in.PID, "user") {
		args = append(args, "-U") // rootless Docker, Podman: uids are mapped
		uid = insideID(sys.ReadFile(procPath(in.PID, "uid_map")), uid)
		gid = insideID(sys.ReadFile(procPath(in.PID, "gid_map")), gid)
	}
	args = append(args, "-S", strconv.Itoa(uid), "-G", strconv.Itoa(gid), "--")
	var extra []*os.File
	if in.container() {
		// the container's programs start only through the agent's helper, which drops
		// root's capabilities first (nsexec.go); fd 3 is the agent's binary
		exe, err := agentBinary()
		if err != nil {
			return err
		}
		defer exe.Close()
		extra = []*os.File{exe}
		args = append(args, "/proc/self/fd/3", nsexecArg)
	}
	args = append(args, "sh", "-c", shEnv+script+action)
	cmd := exec.CommandContext(ctx, "nsenter", args...)
	cmd.ExtraFiles = extra
	cmd.Env = execEnv(in, s)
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

// execUser: who the database's tools run as. In a container, the server's own user: it owns
// the server's socket and files (a Redis socket of 0770, an RDB of 0600, Mongo's 0700 socket)
// and needs no capability at all. MySQL stays root there (without capabilities, nsexec.go):
// root@localhost of MariaDB logs in by the socket's uid. On the host, the host's own tools as
// root (/root/.my.cnf, debian.cnf, a Redis .conf of 0640) for a server of the system
// (trustedOwner); any other process that is named like a database gets no more rights than
// its owner has. Postgres always runs as its own user: peer authentication lets in no other.
func execUser(in instance) (uid, gid int) {
	switch {
	case in.Kind == protocol.SourcePostgres:
		return in.UID, in.GID
	case in.container() && in.Kind != protocol.SourceMySQL:
		return in.UID, in.GID
	case !in.container() && !in.trustedOwner():
		return in.UID, in.GID
	}
	return 0, 0
}

// dbUsers: the system accounts packages run each database under.
var dbUsers = map[string][]string{
	protocol.SourcePostgres: {"postgres"},
	protocol.SourceMySQL:    {"mysql", "mariadb"},
	protocol.SourceMongo:    {"mongodb", "mongod"},
	protocol.SourceRedis:    {"redis", "valkey", "keydb"},
}

// userName is the login name of a uid; replaced in tests.
var userName = func(uid int) string {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return ""
	}
	return u.Username
}

// trustedOwner: the server was started by the system, not by some user of it. The process
// name alone proves nothing: anyone on the machine can pick it.
func (in instance) trustedOwner() bool {
	return in.UID == 0 || slices.Contains(dbUsers[in.Kind], userName(in.UID))
}

// agentBinary opens the agent's own executable for nsexec: by fd, since its path does not
// exist inside the container. It must be static (CGO_ENABLED=0, as releases are): the
// container has neither the host's loader nor its libc.
func agentBinary() (*os.File, error) {
	p, err := os.Executable()
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p) //nolint:gosec // our own binary
	if err != nil {
		return nil, err
	}
	if e, err := elf.NewFile(f); err == nil {
		for _, prog := range e.Progs {
			if prog.Type == elf.PT_INTERP {
				f.Close()
				return nil, errors.New("агент собран с динамической линковкой и не может запускаться в контейнере: соберите его с CGO_ENABLED=0")
			}
		}
	}
	return f, nil
}

// insideID maps a host uid/gid to the one inside a user namespace ("inside outside count"
// lines of /proc/<pid>/uid_map): -S/-G of nsenter -U are the namespace's own ids.
func insideID(idMap string, id int) int {
	for _, line := range strings.Split(idMap, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		in, err1 := strconv.Atoi(f[0])
		out, err2 := strconv.Atoi(f[1])
		n, err3 := strconv.Atoi(f[2])
		if err1 == nil && err2 == nil && err3 == nil && id >= out && id < out+n {
			return in + id - out
		}
	}
	return id
}

func sameNS(pid int, ns string) bool {
	self, err1 := os.Readlink(filepath.Join(procRoot, "self", "ns", ns))
	other, err2 := os.Readlink(procPath(pid, "ns", ns))
	return err1 == nil && err2 == nil && self == other
}

func looksLikeAuth(msg string) bool {
	for _, w := range []string{"Access denied", "password authentication failed", "fe_sendauth", "Authentication failed", "requires authentication", "NOAUTH", "WRONGPASS", "Peer authentication failed"} {
		if strings.Contains(msg, w) {
			return true
		}
	}
	return false
}

func authError(s protocol.Source, msg string) error {
	return errors.Join(errAuth, errors.New(sys.Tail(msg, 300)+
		". Если пароль задан не в настройках, которые видит агент, укажите логин на сервере: sudo mansur db-login "+loginKey(s)))
}

// dataDir asks a dumped database where its files are and returns those host paths: the
// dump holds the data, and a live database copied file by file is not consistent.
// Marzban keeps MySQL in /var/lib/marzban/mysql, inside the folder backed up for the panel;
// every compose project with ./pgdata sent its raw database along with the dump (2026-12-20).
func dataDir(ctx context.Context, in instance, s protocol.Source) []string {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var out bytes.Buffer
	if err := instExec(ctx, in, s, dataDirAction[in.Kind], &out); err != nil {
		return nil
	}
	dir := filepath.Clean(strings.TrimSpace(out.String()))
	if !filepath.IsAbs(dir) || dir == "/" {
		return nil
	}
	return in.hostPathsOf(dir)
}

// serverVersion asks the server its version and picks the image a throwaway check server
// of the same version comes from, for a server that runs outside Docker.
func serverVersion(ctx context.Context, in instance, s protocol.Source) (version, image string) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var out bytes.Buffer
	if err := instExec(ctx, in, s, versionAction[in.Kind], &out); err != nil {
		return "", ""
	}
	v := firstField(lastLine(out.String()))
	switch in.Kind {
	case protocol.SourcePostgres:
		return v, "postgres:" + major(v)
	case protocol.SourceMySQL:
		return v, mysqlImage(v)
	case protocol.SourceMongo:
		return v, "mongo:" + majorMinor(v)
	case protocol.SourceRedis:
		flavour, ver, _ := strings.Cut(lastLine(out.String()), " ")
		if flavour == "valkey" {
			return ver, "valkey/valkey:" + major(ver)
		}
		return ver, "redis:" + major(ver)
	}
	return v, ""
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
