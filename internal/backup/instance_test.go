package backup

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

// fakeProc builds a /proc tree: what the kernel shows for each process.
type fakeProc struct {
	pid, ppid int
	comm      string
	argv      []string
	cgroup    string
	pidNS     string
	fds       []string // socket inodes
	cwd       string
}

func writeProc(t *testing.T, root string, ps []fakeProc, netUnix, netTCP string) {
	t.Helper()
	_ = os.MkdirAll(filepath.Join(root, "self", "ns"), 0o755)
	_ = os.Symlink("pid:[4026531836]", filepath.Join(root, "self", "ns", "pid"))
	for _, p := range ps {
		d := filepath.Join(root, strconv.Itoa(p.pid))
		_ = os.MkdirAll(filepath.Join(d, "ns"), 0o755)
		_ = os.MkdirAll(filepath.Join(d, "fd"), 0o755)
		_ = os.MkdirAll(filepath.Join(d, "net"), 0o755)
		_ = os.WriteFile(filepath.Join(d, "stat"), []byte(strconv.Itoa(p.pid)+" ("+p.comm+") S "+strconv.Itoa(p.ppid)+" 1 1 0 -1"), 0o644)
		_ = os.WriteFile(filepath.Join(d, "cmdline"), []byte(strings.Join(p.argv, "\x00")+"\x00"), 0o644)
		_ = os.WriteFile(filepath.Join(d, "cgroup"), []byte(p.cgroup), 0o644)
		_ = os.WriteFile(filepath.Join(d, "status"), []byte("Name:\t"+p.comm+"\nUid:\t999\t999\t999\t999\nGid:\t998\t998\t998\t998\n"), 0o644)
		_ = os.Symlink(p.pidNS, filepath.Join(d, "ns", "pid"))
		if p.cwd != "" {
			_ = os.Symlink(p.cwd, filepath.Join(d, "cwd"))
		}
		for i, ino := range p.fds {
			_ = os.Symlink("socket:["+ino+"]", filepath.Join(d, "fd", strconv.Itoa(i+3)))
		}
		_ = os.WriteFile(filepath.Join(d, "net", "unix"), []byte(netUnix), 0o644)
		_ = os.WriteFile(filepath.Join(d, "net", "tcp"), []byte(netTCP), 0o644)
	}
}

const (
	hostNS  = "pid:[4026531836]"
	otherNS = "pid:[4026532888]"
	netUnix = "Num       RefCount Protocol Flags    Type St Inode Path\n" +
		"0000000000000000: 00000002 00000000 00010000 0001 01 1001 /run/postgresql/.s.PGSQL.5433\n" +
		"0000000000000000: 00000003 00000000 00000000 0001 03 1002 /run/postgresql/.s.PGSQL.5433\n" + // a client connection
		"0000000000000000: 00000002 00000000 00010000 0001 01 2001 /run/redis/redis.sock\n" +
		"0000000000000000: 00000002 00000000 00010000 0001 01 2002 @abstract\n"
	netTCP = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:1539 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 1003 1 0000000000000000\n" +
		"   1: 0100007F:1539 0100007F:D431 01 00000000:00000000 00:00000000 00000000   999        0 1004 1 0000000000000000\n"
)

func TestFindInstances(t *testing.T) {
	root := t.TempDir()
	bundle := filepath.Join(t.TempDir(), "io.containerd.runtime.v2.task", "mtest", "ctrpg")
	_ = os.MkdirAll(bundle, 0o755)
	_ = os.WriteFile(filepath.Join(bundle, "config.json"), []byte(`{"process":{"args":["docker-entrypoint.sh","postgres"],"env":["PATH=/usr/bin","POSTGRES_DB=crm"]},"mounts":[]}`), 0o644)
	dockerCg := "0::/system.slice/docker-" + strings.Repeat("a", 64) + ".scope\n"
	k8sCg := "0::/kubepods.slice/kubepods-besteffort.slice/cri-containerd-" + strings.Repeat("b", 64) + ".scope\n"
	writeProc(t, root, []fakeProc{
		// Postgres from apt, its second cluster on a socket and port 5433, and one backend
		{pid: 100, ppid: 1, comm: "postgres", argv: []string{"/usr/lib/postgresql/16/bin/postgres", "-D", "/var/lib/postgresql/16/b"},
			cgroup: "0::/system.slice/system-postgresql.slice/postgresql@16-b.service\n", pidNS: hostNS, fds: []string{"1001", "1003"}},
		{pid: 101, ppid: 100, comm: "postgres", argv: []string{"postgres: 16/b: checkpointer"}, cgroup: "0::/system.slice/postgresql@16-b.service\n", pidNS: hostNS},
		// Redis from apt that listens only on a socket, retitled; Debian sandboxes it (PrivateTmp,
		// ProtectSystem), so it has its own mount namespace but not its own PID one
		{pid: 200, ppid: 1, comm: "redis-server", argv: []string{"/usr/bin/redis-server 127.0.0.1:0"}, cgroup: "0::/system.slice/redis-server.service\n", pidNS: hostNS, fds: []string{"2001", "2002"}},
		// Supabase in Docker: a Nix wrapper
		{pid: 300, ppid: 1, comm: ".postgres-wrapp", argv: []string{"/usr/bin/postgres", "-D", "/etc/postgresql"}, cgroup: dockerCg, pidNS: otherNS},
		// a sidecar built FROM postgres that runs cron, and an exporter
		{pid: 400, ppid: 1, comm: "go-cron", argv: []string{"go-cron", "@daily", "/backup.sh"}, cgroup: dockerCg, pidNS: otherNS},
		{pid: 401, ppid: 1, comm: "postgres_export", argv: []string{"/bin/postgres_exporter"}, cgroup: dockerCg, pidNS: otherNS},
		// Valkey in k3s, a sentinel, ClickHouse
		{pid: 500, ppid: 1, comm: "valkey-server", argv: []string{"valkey-server *:6379"}, cgroup: k8sCg, pidNS: otherNS},
		{pid: 501, ppid: 1, comm: "redis-server", argv: []string{"redis-server *:26379 [sentinel]"}, cgroup: k8sCg, pidNS: otherNS},
		// started with `ctr run` (containerd, no Docker): the shim's working dir is the bundle
		{pid: 699, ppid: 1, comm: "containerd-shim", argv: []string{"/usr/bin/containerd-shim-runc-v2"}, cgroup: "0::/\n", pidNS: hostNS, cwd: bundle},
		{pid: 700, ppid: 699, comm: "postgres", argv: []string{"postgres"}, cgroup: "0::/mtest/ctrpg\n", pidNS: otherNS},
		{pid: 600, ppid: 1, comm: "clickhouse-serv", argv: []string{"/usr/bin/clickhouse-server", "--config-file=/etc/clickhouse-server/config.xml"}, cgroup: "0::/system.slice/clickhouse-server.service\n", pidNS: hostNS},
	}, netUnix, netTCP)
	old := procRoot
	procRoot = root
	defer func() { procRoot = old }()

	insts, unsupported := findInstances(context.Background())
	type got struct {
		pid           int
		kind, runtime string
		socks         []string
		ports         []int
	}
	var have []got
	for _, in := range insts {
		have = append(have, got{in.PID, in.Kind, in.Runtime, in.Sockets, in.Ports})
	}
	want := []got{
		{100, protocol.SourcePostgres, "host", []string{"/run/postgresql/.s.PGSQL.5433"}, []int{5433}},
		{200, protocol.SourceRedis, "host", []string{"/run/redis/redis.sock"}, nil},
		{300, protocol.SourcePostgres, "docker", nil, nil},
		{500, protocol.SourceRedis, "containerd", nil, nil},
		{700, protocol.SourcePostgres, "containerd", nil, nil},
	}
	if !reflect.DeepEqual(have, want) {
		t.Fatalf("instances:\n got %+v\nwant %+v", have, want)
	}
	if insts[0].Unit != "postgresql@16-b.service" || insts[0].UID != 999 {
		t.Errorf("host postgres: unit %q uid %d", insts[0].Unit, insts[0].UID)
	}
	if len(unsupported) != 1 || !strings.HasPrefix(unsupported[0], "ClickHouse|") {
		t.Errorf("unsupported = %v", unsupported)
	}
	// how they go into the plan
	if s := insts[0].source(); s.Port != 5433 || s.Container != "" {
		t.Errorf("host postgres source %+v", s)
	}
	if s := insts[1].source(); s.Path != "/run/redis/redis.sock" || s.Port != 0 {
		t.Errorf("socket-only redis source %+v", s)
	}
	if k := loginKey(insts[1].source()); k != "redis@run_redis_redis.sock" {
		t.Errorf("login key %q", k)
	}
	if c := insts[4]; c.Name != "mtest/ctrpg" || envValue(c.Env, "POSTGRES_DB") != "crm" || c.source().Container != "mtest/ctrpg" {
		t.Errorf("ctr container: name %q env %v", c.Name, c.Env)
	}
}

func TestSocketAndPortFor(t *testing.T) {
	if s := socketFor(protocol.SourceMySQL, []string{"/run/mysqld/mysqlx.sock", "/run/mysqld/mysqld.sock"}); s != "/run/mysqld/mysqld.sock" {
		t.Error(s)
	}
	if p := portFor(protocol.SourceMySQL, []int{33060, 3306}); p != 3306 {
		t.Error(p)
	}
	if s := socketFor(protocol.SourcePostgres, []string{"/tmp/x.sock", "/run/postgresql/.s.PGSQL.5432"}); s != "/run/postgresql/.s.PGSQL.5432" {
		t.Error(s)
	}
}

func TestBundles(t *testing.T) {
	conmon := []string{"/usr/bin/conmon", "--api-version", "1", "-c", "bd61", "-b", "/var/lib/containers/storage/overlay-containers/bd61/userdata", "-n", "pdvk"}
	if b := argValue(conmon, "-b", "--bundle"); b != "/var/lib/containers/storage/overlay-containers/bd61/userdata" {
		t.Errorf("conmon bundle %q", b)
	}
	if n := argValue(conmon, "-n", "--name"); n != "pdvk" {
		t.Errorf("conmon name %q", n)
	}
	if b := argValue([]string{"runc", "create", "--bundle=/x"}, "-b", "--bundle"); b != "/x" {
		t.Errorf("runc bundle %q", b)
	}
	for dir, want := range map[string]string{
		"/run/docker/containerd/daemon/io.containerd.runtime.v2.task/moby/0123abcd": "moby|0123abcd",
		"/run/containerd/io.containerd.runtime.v2.task/k8s.io/fe12":                 "k8s.io|fe12",
		"/run/containerd/io.containerd.runtime.v2.task/default/web":                 "default|web",
		"/var/lib/containers/storage/overlay-containers/bd61/userdata":              "|",
	} {
		ns, id, _ := containerdBundle(dir)
		if ns+"|"+id != want {
			t.Errorf("%s: %s|%s, want %s", dir, ns, id, want)
		}
	}
}

func TestInsideID(t *testing.T) {
	// rootless Podman: root inside is the user 1000, 1..65536 inside are 100000.. on the host
	m := "         0       1000          1\n         1     100000      65536\n"
	for host, want := range map[int]int{1000: 0, 100000: 1, 100998: 999, 5: 5} {
		if got := insideID(m, host); got != want {
			t.Errorf("%d: %d, want %d", host, got, want)
		}
	}
}
