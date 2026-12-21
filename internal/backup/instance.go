package backup

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

// A database server is a process in the host's kernel, whatever started it: systemd, Docker,
// Podman, containerd (k3s), LXC, supervisor, a screen session. The agent finds databases in
// /proc, not through one runtime's view, and gets into each one the same way (dbexec.go:
// nsenter into the process's namespaces). A runtime only adds what /proc cannot tell:
// the environment the server was started with (Postgres and Redis overwrite their own) and
// a name for people.

// instance is one running database server.
type instance struct {
	PID      int
	Kind     string
	UID, GID int
	// Runtime: "host" (the agent's own PID namespace), "docker", "podman", "containerd",
	// "lxc" or "container" (some other isolation).
	Runtime string
	ID      string // container id: from the cgroup, else the runtime's bundle or monitor
	Name    string // the container's name for people; empty on the host
	Image   string
	Env     []string // the environment the server was started with, as far as it is known
	Args    []string // its command line before the server retitled itself
	Mounts  []docker.Mount
	Sockets []string // unix sockets it listens on, as paths in its own mount namespace
	Ports   []int    // TCP ports it listens on
	Unit    string   // systemd unit on the host
	Compose string   // compose project dir (Docker)
	Labels  map[string]string
}

// container: in a namespace of its own, so paths have to be mapped to the host.
func (in instance) container() bool { return in.Runtime != "host" }

// label is how the plan and alerts name it.
func (in instance) label() string {
	if in.Name != "" {
		return in.Name
	}
	if len(in.Ports) > 0 {
		return fmt.Sprintf("порт %d", in.Ports[0])
	}
	if len(in.Sockets) > 0 {
		return in.Sockets[0]
	}
	return fmt.Sprintf("pid %d", in.PID)
}

// procRoot is /proc; tests point it at a fake tree.
var procRoot = "/proc"

func procPath(pid int, parts ...string) string {
	return filepath.Join(append([]string{procRoot, strconv.Itoa(pid)}, parts...)...)
}

type proc struct {
	pid, ppid int
	comm      string
	argv      []string
}

func readProc(pid int) (proc, bool) {
	stat, err := os.ReadFile(procPath(pid, "stat"))
	if err != nil {
		return proc{}, false
	}
	p := proc{pid: pid}
	// "pid (comm) state ppid ...": comm may hold spaces and parentheses
	s := string(stat)
	open, closing := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if open < 0 || closing < open {
		return proc{}, false
	}
	p.comm = s[open+1 : closing]
	if f := strings.Fields(s[closing+1:]); len(f) > 1 {
		p.ppid, _ = strconv.Atoi(f[1])
	}
	if b, err := os.ReadFile(procPath(pid, "cmdline")); err == nil {
		for _, a := range strings.Split(strings.TrimRight(string(b), "\x00"), "\x00") {
			if a != "" {
				p.argv = append(p.argv, a)
			}
		}
	}
	return p, true
}

// kindOf: the database a process is, by its short name or the program of its command line
// (a Nix wrapper is ".postgres-wrapp" in comm, "/usr/bin/postgres" in argv).
func kindOf(p proc, table map[string]string) string {
	if k := table[p.comm]; k != "" {
		return k
	}
	if len(p.argv) > 0 {
		// Redis retitles itself "redis-server *:6379": the program is the first word
		return table[docker.ProgName(strings.Fields(p.argv[0])[0])]
	}
	return ""
}

func allPids() []int {
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	var pids []int
	for _, e := range ents {
		if n, err := strconv.Atoi(e.Name()); err == nil {
			pids = append(pids, n)
		}
	}
	sort.Ints(pids)
	return pids
}

// findInstances lists the database servers running on this machine, and the ones of a
// kind the agent cannot dump (ClickHouse, Dragonfly...) as "Name|label" for the plan's notes.
func findInstances(ctx context.Context) ([]instance, []string) {
	procs := map[int]proc{}
	for _, pid := range allPids() {
		if p, ok := readProc(pid); ok {
			procs[pid] = p
		}
	}
	var out []instance
	var unsupported []string
	var dockerByID map[string]docker.Container
	for _, pid := range sortedKeys(procs) {
		p := procs[pid]
		kind := kindOf(p, serverProcs)
		if kind == "" {
			if name := kindOf(p, unsupportedProcs); name != "" && kindOf(procs[p.ppid], unsupportedProcs) == "" {
				in := describe(ctx, p, procs, &dockerByID)
				unsupported = append(unsupported, name+"|"+in.label())
			}
			continue
		}
		// a server's own children (Postgres backends, Redis' background save) are the same instance
		if kindOf(procs[p.ppid], serverProcs) == kind {
			continue
		}
		// redis-server --sentinel watches other servers and holds no data
		if kind == protocol.SourceRedis && strings.Contains(strings.Join(p.argv, " "), "sentinel") {
			continue
		}
		in := describe(ctx, p, procs, &dockerByID)
		in.Kind = kind
		if strings.HasPrefix(in.Name, "mansur-rt-") {
			continue // our own throwaway check server
		}
		out = append(out, in)
	}
	return out, unsupported
}

func sortedKeys(m map[int]proc) []int {
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	return keys
}

var (
	containerID = regexp.MustCompile(`[0-9a-f]{64}`)
	unitName    = regexp.MustCompile(`/([^/]+\.service)`)
)

// describe fills in where a server runs and what is known about how it was started.
func describe(ctx context.Context, p proc, procs map[int]proc, dockerByID *map[string]docker.Container) instance {
	in := instance{PID: p.pid, Args: p.argv}
	in.UID, in.GID = procOwner(p.pid)
	in.Sockets, in.Ports = listening(p.pid)
	cg := sys.ReadFile(procPath(p.pid, "cgroup"))
	in.ID = containerID.FindString(cg)
	switch {
	case strings.Contains(cg, "libpod"):
		in.Runtime = "podman"
	case strings.Contains(cg, "kubepods") || strings.Contains(cg, "cri-containerd"):
		in.Runtime = "containerd"
	case strings.Contains(cg, "docker"):
		in.Runtime = "docker"
	case strings.Contains(cg, "lxc"):
		in.Runtime = "lxc"
	// not "same mount namespace": a systemd service with PrivateTmp or ProtectSystem (Debian's
	// redis-server, mariadb) has its own, yet it is on the host. Containers get their own PID one.
	case sameNS(p.pid, "pid"):
		in.Runtime = "host"
		if m := unitName.FindStringSubmatch(cg); m != nil {
			in.Unit = m[1]
		}
	default:
		in.Runtime = "container"
	}
	if in.Runtime == "host" {
		in.Env = environ(p.pid)
		return in
	}
	// OCI runtimes (runc under Docker, containerd, Podman) keep the container's spec in a
	// bundle dir that is the working dir of its shim: env, args and mounts, for all of them.
	bundleName := ""
	if spec, bundle, monitor, ok := ociSpecOf(p.pid, procs); ok {
		in.Env, in.Args = spec.Process.Env, spec.Process.Args
		// conmon is given the container's id and name: Podman's, rootless ones too (root's
		// `podman inspect` does not see those), whatever the cgroup looks like
		if len(monitor) > 0 && filepath.Base(monitor[0]) == "conmon" {
			if in.Runtime == "container" {
				in.Runtime = "podman"
			}
			if id := argValue(monitor, "-c", "--cid"); in.ID == "" {
				in.ID = id
			}
			bundleName = argValue(monitor, "-n", "--name")
		}
		if ns, id, ok := containerdBundle(bundle); ok {
			if in.ID == "" {
				in.ID = id
			}
			if in.Runtime == "container" {
				in.Runtime = "containerd"
			}
			if ns != "moby" && ns != "k8s.io" {
				bundleName = ns + "/" + id
			}
		}
		for _, m := range spec.Mounts {
			if m.Type == "bind" || hasOpt(m.Options, "bind") || hasOpt(m.Options, "rbind") {
				in.Mounts = append(in.Mounts, docker.Mount{Type: "bind", Source: m.Source, Destination: m.Destination})
			}
		}
		in.Name = firstNonEmpty(spec.Annotations["io.kubernetes.cri.container-name"], spec.Annotations["io.kubernetes.container.name"])
		if pod := firstNonEmpty(spec.Annotations["io.kubernetes.cri.sandbox-name"], spec.Annotations["io.kubernetes.pod.name"]); pod != "" && in.Name != "" {
			in.Name = pod + "/" + in.Name
		}
		in.Image = spec.Annotations["io.kubernetes.cri.image-name"]
	}
	if len(in.Env) == 0 {
		in.Env = environ(p.pid)
	}
	// Docker knows the name, the image, the compose project and named volumes
	if in.Runtime == "docker" && in.ID != "" {
		if *dockerByID == nil {
			*dockerByID = map[string]docker.Container{}
			if cs, err := docker.List(ctx); err == nil {
				for _, c := range cs {
					(*dockerByID)[c.ID] = c
				}
			}
		}
		if c, ok := (*dockerByID)[in.ID]; ok {
			in.Name, in.Image, in.Compose, in.Labels = c.Name, c.Image, c.ComposeDir, c.Labels
			in.Mounts = c.Mounts
			if len(in.Env) == 0 || in.Env[0] == "" {
				in.Env = c.Env
			}
			if len(in.Args) == 0 {
				in.Args = c.Args
			}
		}
	}
	if in.Runtime == "podman" && in.ID != "" && sys.Has("podman") {
		if out, err := sys.Run(ctx, 15*time.Second, "podman", "inspect", "--format", "{{.Name}}|{{.ImageName}}", in.ID); err == nil {
			in.Name, in.Image, _ = strings.Cut(strings.TrimSpace(out), "|")
		}
	}
	// a name is what keeps the plan's entry and the dump's file the same from one backup to
	// the next: the runtime's own, else the bundle's, else the id
	if in.Name == "" {
		in.Name = bundleName
	}
	if in.Name == "" {
		in.Name = in.ID[:min(12, len(in.ID))]
	}
	if in.Name == "" {
		in.Name = fmt.Sprintf("pid%d", in.PID) // no runtime we know: still backed up, under its process
	}
	return in
}

func hasOpt(opts []string, o string) bool {
	for _, x := range opts {
		if x == o {
			return true
		}
	}
	return false
}

// procOwner: 65534 (nobody) when the process is already gone, never root by default.
func procOwner(pid int) (int, int) {
	uid, gid := 65534, 65534
	for _, line := range strings.Split(sys.ReadFile(procPath(pid, "status")), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "Uid:":
			if n, err := strconv.Atoi(f[1]); err == nil {
				uid = n
			}
		case "Gid:":
			if n, err := strconv.Atoi(f[1]); err == nil {
				gid = n
			}
		}
	}
	return uid, gid
}

func environ(pid int) []string {
	var env []string
	for _, e := range strings.Split(sys.ReadFile(procPath(pid, "environ")), "\x00") {
		if strings.Contains(e, "=") {
			env = append(env, e)
		}
	}
	return env
}

type ociSpec struct {
	Process struct {
		Args []string `json:"args"`
		Env  []string `json:"env"`
	} `json:"process"`
	Mounts []struct {
		Destination string   `json:"destination"`
		Type        string   `json:"type"`
		Source      string   `json:"source"`
		Options     []string `json:"options"`
	} `json:"mounts"`
	Annotations map[string]string `json:"annotations"`
}

// ociSpecOf finds the OCI bundle of the container a process runs in: the nearest ancestor
// whose working dir holds config.json (containerd-shim for Docker and containerd, conmon
// for Podman).
// ociSpecOf finds the container's spec through its monitor process (containerd's shim,
// Podman's conmon), which it returns too.
func ociSpecOf(pid int, procs map[int]proc) (spec ociSpec, bundle string, monitor []string, ok bool) {
	cur := procs[pid].ppid
	for i := 0; i < 8 && cur > 1; i++ {
		var dirs []string
		if b := argValue(procs[cur].argv, "-b", "--bundle"); b != "" {
			dirs = append(dirs, b) // conmon (Podman) is given it
		}
		if dir, err := os.Readlink(procPath(cur, "cwd")); err == nil {
			dirs = append(dirs, dir) // containerd's shim works in it
		}
		for _, dir := range dirs {
			if b, err := os.ReadFile(filepath.Join(dir, "config.json")); err == nil {
				var s ociSpec
				if json.Unmarshal(b, &s) == nil && len(s.Process.Args) > 0 {
					return s, dir, procs[cur].argv, true
				}
			}
		}
		cur = procs[cur].ppid
	}
	return ociSpec{}, "", nil, false
}

// argValue: the value of a flag given as "-b dir", "--bundle dir" or "--bundle=dir".
func argValue(argv []string, flags ...string) string {
	for i, a := range argv {
		for _, f := range flags {
			switch {
			case a == f && i+1 < len(argv):
				return argv[i+1]
			case strings.HasPrefix(f, "--") && strings.HasPrefix(a, f+"="):
				return strings.TrimPrefix(a, f+"=")
			}
		}
	}
	return ""
}

// containerdBundle: containerd keeps a container's bundle in .../io.containerd.runtime.v2.task/
// <namespace>/<id>: Docker's are in "moby", Kubernetes' in "k8s.io", and `ctr` or nerdctl
// ones in a namespace of their own, with a name for an id ("default/web").
func containerdBundle(dir string) (ns, id string, ok bool) {
	_, rest, found := strings.Cut(dir, "/io.containerd.runtime.v2.task/")
	if !found {
		return "", "", false
	}
	ns, id, ok = strings.Cut(rest, "/")
	return ns, id, ok && ns != "" && id != "" && !strings.Contains(id, "/")
}

// listening returns the unix sockets and TCP ports the process listens on: its own socket
// fds matched in its network namespace's tables. No guessing of paths or default ports.
func listening(pid int) (sockets []string, ports []int) {
	inodes := map[string]bool{}
	fds, _ := os.ReadDir(procPath(pid, "fd"))
	for _, fd := range fds {
		if l, err := os.Readlink(procPath(pid, "fd", fd.Name())); err == nil && strings.HasPrefix(l, "socket:[") {
			inodes[strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")] = true
		}
	}
	if len(inodes) == 0 {
		return nil, nil
	}
	return parseNetUnix(sys.ReadFile(procPath(pid, "net", "unix")), inodes),
		append(parseNetTCP(sys.ReadFile(procPath(pid, "net", "tcp")), inodes), parseNetTCP(sys.ReadFile(procPath(pid, "net", "tcp6")), inodes)...)
}

// parseNetUnix: "Num RefCount Protocol Flags Type St Inode Path"; listening sockets carry
// the __SO_ACCEPTCON flag (0x10000). Abstract sockets (@name) have no file to connect to.
func parseNetUnix(table string, inodes map[string]bool) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(table))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || !inodes[f[6]] || !strings.HasPrefix(f[7], "/") {
			continue
		}
		if flags, err := strconv.ParseUint(f[3], 16, 32); err == nil && flags&0x10000 != 0 {
			out = append(out, f[7])
		}
	}
	return out
}

// parseNetTCP: "sl local rem st ... inode"; st 0A is LISTEN.
func parseNetTCP(table string, inodes map[string]bool) []int {
	var out []int
	sc := bufio.NewScanner(strings.NewReader(table))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 || f[3] != "0A" || !inodes[f[9]] {
			continue
		}
		if _, port, ok := strings.Cut(f[1], ":"); ok {
			if n, err := strconv.ParseInt(port, 16, 32); err == nil && !containsInt(out, int(n)) {
				out = append(out, int(n))
			}
		}
	}
	return out
}

func containsInt(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// hostPathsOf maps a path in the server's own filesystem to where it lies on the host.
func (in instance) hostPathsOf(inside string) []string {
	if !in.container() {
		return []string{inside}
	}
	return hostPaths(in.Mounts, inside)
}

// loginKey names a server for `mansur db-login`: the container's name, or on the host the
// kind and where it listens ("mysql@3306", "redis@run_redis_redis.sock").
func loginKey(s protocol.Source) string {
	if s.Container != "" {
		return strings.ReplaceAll(s.Container, "/", "_")
	}
	if s.Port != 0 {
		return fmt.Sprintf("%s@%d", s.Kind, s.Port)
	}
	return s.Kind + "@" + strings.ReplaceAll(strings.TrimPrefix(s.Path, "/"), "/", "_")
}

// resolve finds the running server a planned source refers to.
func resolve(ctx context.Context, s protocol.Source) (instance, error) {
	insts, _ := findInstances(ctx)
	for _, in := range insts {
		if in.Kind != s.Kind {
			continue
		}
		switch {
		case s.Container != "":
			if in.Name == s.Container {
				return in, nil
			}
		case s.Port != 0:
			if !in.container() && containsInt(in.Ports, s.Port) {
				return in, nil
			}
		case s.Path != "":
			for _, sock := range in.Sockets {
				if !in.container() && sock == s.Path {
					return in, nil
				}
			}
		}
	}
	return instance{}, fmt.Errorf("%s сейчас не запущен", sourceLabel(s))
}

// source is how a server goes into the plan.
func (in instance) source() protocol.Source {
	s := protocol.Source{Kind: in.Kind, Image: in.Image}
	switch {
	case in.container():
		s.Container = in.Name
	case len(in.Ports) > 0:
		s.Port = in.Ports[0]
	case len(in.Sockets) > 0:
		s.Path = in.Sockets[0]
	}
	return s
}
