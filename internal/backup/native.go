package backup

// Databases installed on the host itself (apt/yum + systemd), outside Docker.
//
// They are found by what listens on TCP (ss -ltnp), not by package names: a port that
// answers is a database that holds data, whatever installed it. Processes inside
// containers are skipped (Docker discovery covers them, also with network_mode: host).
//
// Credentials never leave the server and are never stored by the agent. Every dump
// re-uses the access the distribution already set up for local administration:
//   - PostgreSQL: peer authentication as the "postgres" system user (runuser);
//   - MySQL/MariaDB: /etc/mysql/debian.cnf, /root/.my.cnf, or root over the unix socket;
//   - Redis: requirepass from its config file, passed through REDISCLI_AUTH;
//   - MongoDB: mongodump without auth (with auth enabled it ends up in Notes).
// When none works, the database goes to Notes and the bot asks the user.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

type listener struct {
	Proc string
	PID  int
	Port int
}

var ssUsers = regexp.MustCompile(`users:\(\("([^"]+)",pid=(\d+)`)

// parseSS reads `ss -Hltnp` output. IPv4 and IPv6 sockets of one process collapse.
func parseSS(out string) []listener {
	seen := map[string]bool{}
	var ls []listener
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		local := f[3]
		i := strings.LastIndex(local, ":")
		if i < 0 {
			continue
		}
		port, err := strconv.Atoi(local[i+1:])
		if err != nil {
			continue
		}
		m := ssUsers.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		pid, _ := strconv.Atoi(m[2])
		key := m[1] + ":" + strconv.Itoa(port)
		if seen[key] {
			continue
		}
		seen[key] = true
		ls = append(ls, listener{Proc: m[1], PID: pid, Port: port})
	}
	sort.Slice(ls, func(i, j int) bool { return ls[i].Port < ls[j].Port })
	return ls
}

// nativeKind maps a listening process to a database kind.
func nativeKind(proc string) string {
	switch proc {
	case "postgres", "postmaster":
		return protocol.SourcePostgres
	case "mysqld", "mariadbd":
		return protocol.SourceMySQL
	case "mongod":
		return protocol.SourceMongo
	case "redis-server", "valkey-server", "keydb-server":
		return protocol.SourceRedis
	}
	return ""
}

var containerCgroup = regexp.MustCompile(`docker|containerd|libpod|kubepods|lxc`)

func inContainer(pid int) bool {
	return containerCgroup.MatchString(sys.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid)))
}

// Panels keep their own layout and their own backup tooling; we say so instead of guessing.
var panels = []struct{ path, name string }{
	{"/usr/local/mgr5", "ISPmanager"},
	{"/usr/local/fastpanel2", "FastPanel"},
	{"/www/server/panel", "aaPanel"},
	{"/usr/local/hestia", "HestiaCP"},
	{"/usr/local/vesta", "VestaCP"},
	{"/usr/local/cpanel", "cPanel"},
	{"/usr/local/psa", "Plesk"},
	{"/usr/local/CyberCP", "CyberPanel"},
}

func panelNotes() []string {
	var notes []string
	for _, p := range panels {
		if sys.Exists(p.path) {
			notes = append(notes, fmt.Sprintf("Панель %s: её сайты и почту лучше бэкапить и её средствами тоже. Базы на этом сервере я сохраняю, папки сайтов добавьте кнопкой «Добавить папку».", p.name))
		}
	}
	return notes
}

// discoverNative finds databases running on the host. It returns sources it can dump
// and notes about the ones it cannot.
func discoverNative(ctx context.Context) ([]protocol.Source, []string) {
	if !sys.Has("ss") {
		return nil, nil
	}
	out, err := sys.Run(ctx, 10*time.Second, "ss", "-Hltnp")
	if err != nil {
		return nil, nil
	}
	var srcs []protocol.Source
	var notes []string
	for _, l := range parseSS(out) {
		kind := nativeKind(l.Proc)
		if kind == "" || inContainer(l.PID) {
			continue
		}
		s, note := probeNative(ctx, kind, l.Port)
		srcs = append(srcs, s...)
		if note != "" {
			notes = append(notes, note)
		}
	}
	return srcs, notes
}

func probeNative(ctx context.Context, kind string, port int) ([]protocol.Source, string) {
	switch kind {
	case protocol.SourcePostgres:
		ver, err := asPostgres(ctx, port, "psql", "-Atc", "SHOW server_version")
		if err != nil {
			return nil, fmt.Sprintf("PostgreSQL на порту %d (без Docker): не смог зайти от системного пользователя postgres, поэтому базы не сохраняю. Обычно это значит, что изменён pg_hba.conf.", port)
		}
		ver = firstField(ver)
		out, err := asPostgres(ctx, port, "psql", "-Atc",
			"SELECT datname FROM pg_database WHERE NOT datistemplate AND datallowconn ORDER BY datname")
		if err != nil {
			return nil, fmt.Sprintf("PostgreSQL на порту %d: не смог получить список баз.", port)
		}
		var srcs []protocol.Source
		for _, db := range strings.Split(out, "\n") {
			db = strings.TrimSpace(db)
			if db == "" || db == "postgres" {
				continue
			}
			srcs = append(srcs, protocol.Source{Kind: kind, Port: port, Database: db, User: "postgres", Version: ver,
				Image: "postgres:" + major(ver)})
		}
		if len(srcs) == 0 {
			return nil, ""
		}
		return srcs, ""
	case protocol.SourceMySQL:
		_, ver, ok := mysqlAuth(ctx)
		if !ok {
			return nil, fmt.Sprintf("MySQL/MariaDB на порту %d (без Docker): нет доступа root ни через сокет, ни через /etc/mysql/debian.cnf или /root/.my.cnf, поэтому базы не сохраняю. Положите логин и пароль в /root/.my.cnf (раздел [client]).", port)
		}
		return []protocol.Source{{Kind: kind, Port: port, Version: ver, Image: mysqlImage(ver)}}, ""
	case protocol.SourceRedis:
		if !sys.Has("redis-cli") && !sys.Has("valkey-cli") {
			return nil, fmt.Sprintf("Redis на порту %d: нет redis-cli, сохранить не могу.", port)
		}
		if _, err := redisCmd(ctx, port, "PING"); err != nil {
			return nil, fmt.Sprintf("Redis на порту %d: не подошёл пароль из конфига, сохранить не могу.", port)
		}
		return []protocol.Source{{Kind: kind, Port: port, Image: "redis"}}, ""
	case protocol.SourceMongo:
		if !sys.Has("mongodump") {
			return nil, fmt.Sprintf("MongoDB на порту %d: не установлен mongodump (пакет mongodb-database-tools), сохранить не могу.", port)
		}
		return []protocol.Source{{Kind: kind, Port: port, Image: "mongo"}}, ""
	}
	return nil, ""
}

func firstField(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return s
}

// major: "16.4" -> "16", "10.11.6-MariaDB" -> "10" (the caller adds minor where needed).
func major(v string) string {
	v, _, _ = strings.Cut(v, ".")
	return v
}

func majorMinor(v string) string {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return v
	}
	return parts[0] + "." + parts[1]
}

func mysqlImage(ver string) string {
	if strings.Contains(strings.ToLower(ver), "mariadb") {
		return "mariadb:" + majorMinor(ver)
	}
	return "mysql:" + majorMinor(ver)
}

// ---------------------------------------------------------------------------
// access helpers

// asPostgres runs a PostgreSQL client tool as the postgres system user (peer auth).
func asPostgres(ctx context.Context, port int, tool string, args ...string) (string, error) {
	full := append([]string{tool, "-p", strconv.Itoa(port)}, args...)
	return sys.Run(ctx, 20*time.Second, "runuser", append([]string{"-u", "postgres", "--"}, full...)...)
}

// mysqlAuth finds the local administrative access the distribution already set up.
func mysqlAuth(ctx context.Context) ([]string, string, bool) {
	var candidates [][]string
	if sys.Exists("/etc/mysql/debian.cnf") {
		candidates = append(candidates, []string{"--defaults-file=/etc/mysql/debian.cnf"})
	}
	if sys.Exists("/root/.my.cnf") {
		candidates = append(candidates, []string{"--defaults-extra-file=/root/.my.cnf"})
	}
	candidates = append(candidates, []string{"-uroot"}) // unix_socket auth, the Debian/Ubuntu default
	client := "mysql"
	if !sys.Has(client) && sys.Has("mariadb") {
		client = "mariadb"
	}
	for _, auth := range candidates {
		out, err := sys.Run(ctx, 15*time.Second, client, append(append([]string{}, auth...), "-N", "-B", "-e", "SELECT VERSION()")...)
		if err == nil && out != "" {
			return auth, firstField(out), true
		}
	}
	return nil, "", false
}

var redisConfigs = []string{"/etc/redis/redis.conf", "/etc/redis/%d.conf", "/etc/redis/redis-%d.conf", "/etc/redis.conf",
	"/etc/valkey/valkey.conf", "/etc/keydb/keydb.conf"}

var requirePass = regexp.MustCompile(`(?m)^\s*requirepass\s+"?([^"\s]+)"?`)

func redisPassword(port int) string {
	for _, c := range redisConfigs {
		if strings.Contains(c, "%d") {
			c = fmt.Sprintf(c, port)
		}
		if m := requirePass.FindStringSubmatch(sys.ReadFile(c)); m != nil {
			return m[1]
		}
	}
	return ""
}

func redisCLI() string {
	if sys.Has("redis-cli") {
		return "redis-cli"
	}
	return "valkey-cli"
}

func redisCmd(ctx context.Context, port int, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute) // SAVE on a big dataset takes a while
	defer cancel()
	cmd := exec.CommandContext(ctx, redisCLI(), append([]string{"-p", strconv.Itoa(port), "--no-auth-warning"}, args...)...)
	cmd.Env = os.Environ()
	if pw := redisPassword(port); pw != "" {
		cmd.Env = append(cmd.Env, "REDISCLI_AUTH="+pw) // not on the command line: ps would show it
	}
	out, err := cmd.CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		return s, fmt.Errorf("%w: %s", err, sys.Tail(s, 300))
	}
	if strings.HasPrefix(s, "NOAUTH") || strings.HasPrefix(s, "WRONGPASS") || strings.HasPrefix(s, "ERR") {
		return s, errors.New(s)
	}
	return s, nil
}

// ---------------------------------------------------------------------------
// dumps

// dumpNative writes a dump of a host database to w.
func dumpNative(ctx context.Context, s protocol.Source, w io.Writer) error {
	run := func(name string, args ...string) error {
		cmd := exec.CommandContext(ctx, name, args...)
		var errb strings.Builder
		cmd.Stdout, cmd.Stderr = w, &errb
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%w: %s", err, sys.Tail(strings.TrimSpace(errb.String()), 400))
		}
		return nil
	}
	switch s.Kind {
	case protocol.SourcePostgres:
		return run("runuser", "-u", "postgres", "--", "pg_dump", "-p", strconv.Itoa(s.Port), "-Fc", s.Database)
	case protocol.SourceMySQL:
		auth, _, ok := mysqlAuth(ctx)
		if !ok {
			return errors.New("нет доступа root к MySQL")
		}
		dump := "mysqldump"
		if sys.Has("mariadb-dump") {
			dump = "mariadb-dump"
		}
		return run(dump, append(auth, "--single-transaction", "--routines", "--events", "--all-databases")...)
	case protocol.SourceMongo:
		return run("mongodump", "--port", strconv.Itoa(s.Port), "--archive", "--gzip")
	case protocol.SourceRedis:
		if _, err := redisCmd(ctx, s.Port, "SAVE"); err != nil {
			return err
		}
		dir, err := redisCmd(ctx, s.Port, "CONFIG", "GET", "dir")
		if err != nil {
			return err
		}
		file, err := redisCmd(ctx, s.Port, "CONFIG", "GET", "dbfilename")
		if err != nil {
			return err
		}
		f, err := os.Open(lastLine(dir) + "/" + lastLine(file))
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(w, f)
		return err
	}
	return fmt.Errorf("unsupported source kind %q", s.Kind)
}

func lastLine(s string) string {
	var last string
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		if t := strings.TrimSpace(sc.Text()); t != "" {
			last = t
		}
	}
	return last
}
