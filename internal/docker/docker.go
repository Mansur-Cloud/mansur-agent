// Package docker talks to Docker through its CLI. The CLI is always present where
// Docker is, and this keeps the agent free of the large Docker SDK (ADR-010).
package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
)

func Available(ctx context.Context) bool {
	if !sys.Has("docker") {
		return false
	}
	_, err := sys.Run(ctx, 5*time.Second, "docker", "info", "--format", "{{.ServerVersion}}")
	return err == nil
}

type Container struct {
	ID            string
	Name          string
	Image         string
	State         string // running / exited / restarting ...
	Health        string // healthy / unhealthy / starting / ""
	RestartPolicy string
	ExitCode      int
	Env           []string // used ONLY locally to find database credentials; never sent anywhere
	Args          []string // entrypoint + cmd, same rule as Env (e.g. redis-server --requirepass)
	Mounts        []Mount
	Ports         []Port
	ComposeDir    string
	ComposeFiles  string
	Labels        map[string]string
}

type Mount struct {
	Type        string `json:"Type"`
	Name        string `json:"Name"`
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
}

type Port struct {
	HostIP   string
	HostPort string
}

type inspect struct {
	ID    string `json:"Id"`
	Name  string `json:"Name"`
	State struct {
		Status   string `json:"Status"`
		ExitCode int    `json:"ExitCode"`
		Health   *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
	Config struct {
		Image      string            `json:"Image"`
		Env        []string          `json:"Env"`
		Entrypoint []string          `json:"Entrypoint"`
		Cmd        []string          `json:"Cmd"`
		Labels     map[string]string `json:"Labels"`
	} `json:"Config"`
	HostConfig struct {
		RestartPolicy struct {
			Name string `json:"Name"`
		} `json:"RestartPolicy"`
	} `json:"HostConfig"`
	Mounts          []Mount `json:"Mounts"`
	NetworkSettings struct {
		Ports map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"Ports"`
	} `json:"NetworkSettings"`
}

// List returns all containers (running and stopped) with inspect details.
func List(ctx context.Context) ([]Container, error) {
	ids, err := sys.Run(ctx, 15*time.Second, "docker", "ps", "-aq", "--no-trunc")
	if err != nil {
		return nil, err
	}
	if ids == "" {
		return nil, nil
	}
	args := append([]string{"inspect"}, strings.Fields(ids)...)
	out, err := sys.Run(ctx, 30*time.Second, "docker", args...)
	if err != nil {
		return nil, err
	}
	var raw []inspect
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		return nil, err
	}
	res := make([]Container, 0, len(raw))
	for _, r := range raw {
		c := Container{ID: r.ID, Name: strings.TrimPrefix(r.Name, "/"), Image: r.Config.Image, State: r.State.Status,
			ExitCode: r.State.ExitCode, RestartPolicy: r.HostConfig.RestartPolicy.Name, Env: r.Config.Env, Args: append(append([]string{}, r.Config.Entrypoint...), r.Config.Cmd...), Mounts: r.Mounts,
			ComposeDir: r.Config.Labels["com.docker.compose.project.working_dir"], ComposeFiles: r.Config.Labels["com.docker.compose.project.config_files"], Labels: r.Config.Labels}
		if r.State.Health != nil {
			c.Health = r.State.Health.Status
		}
		for _, binds := range r.NetworkSettings.Ports {
			for _, b := range binds {
				c.Ports = append(c.Ports, Port{HostIP: b.HostIP, HostPort: b.HostPort})
			}
		}
		res = append(res, c)
	}
	return res, nil
}

func (c Container) EnvVar(k string) string {
	for _, e := range c.Env {
		if key, v, ok := strings.Cut(e, "="); ok && key == k {
			return v
		}
	}
	return ""
}

// Inspect returns one container by name.
func Inspect(ctx context.Context, name string) (Container, error) {
	all, err := List(ctx)
	if err != nil {
		return Container{}, err
	}
	for _, c := range all {
		if c.Name == name {
			return c, nil
		}
	}
	return Container{}, fmt.Errorf("контейнер %s не найден", name)
}

// Processes lists the command names (comm, at most 15 characters) of the processes
// running in a container, as the host sees them: no exec, nothing installed inside needed.
func Processes(ctx context.Context, name string) ([]string, error) {
	out, err := sys.Run(ctx, 10*time.Second, "docker", "top", name, "-o", "pid,comm,args")
	if err != nil {
		return nil, err
	}
	return parseTop(out), nil
}

// parseTop returns the process names in `docker top -o pid,comm,args`: the kernel's short
// name (cut to 15 characters) and the program of the command line. Both are needed: a
// wrapped binary shows as ".postgres-wrapp" in comm (supabase/postgres, built with Nix),
// and only its command line says "/usr/bin/postgres".
func parseTop(out string) []string {
	lines := strings.Split(out, "\n")
	cols := colStarts(lines[0])
	seen := map[string]bool{}
	var names []string
	add := func(n string) {
		if n != "" && !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	for _, line := range lines[1:] {
		if len(cols) < 3 || len(line) <= cols[2] {
			if f := strings.Fields(line); len(f) >= 2 {
				add(f[1])
			}
			continue
		}
		add(strings.TrimSpace(line[cols[1]:cols[2]]))
		if f := strings.Fields(line[cols[2]:]); len(f) > 0 {
			add(progName(f[0]))
		}
	}
	return names
}

// colStarts: where each column of a header line starts (docker aligns rows to it).
func colStarts(header string) []int {
	var cols []int
	for i := range header {
		if header[i] != ' ' && (i == 0 || header[i-1] == ' ') {
			cols = append(cols, i)
		}
	}
	return cols
}

// progName: "postgres: main: checkpointer" (a retitled backend), "/usr/bin/postgres" and
// ".postgres-wrapped" are all postgres.
func progName(arg string) string {
	n := path.Base(strings.TrimSuffix(arg, ":"))
	return strings.TrimSuffix(strings.TrimPrefix(n, "."), "-wrapped")
}

// RedisConn is how to reach redis-server inside its container, as it was started.
type RedisConn struct {
	Pass   string // --requirepass
	Conf   string // config file path
	Port   string // --port; "0" means TCP is off
	Socket string // --unixsocket
}

// RedisArgs finds what redis-server was started with. Redis rewrites its process title, so
// inside the container /proc/1/cmdline no longer shows the flags; docker inspect still does.
// Remnawave runs valkey with "--port 0 --unixsocket /var/run/valkey/valkey.sock": nothing
// listens on 127.0.0.1:6379 there (found on a real server 2026-12-20).
func RedisArgs(args []string) RedisConn {
	var r RedisConn
	for i, a := range args {
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		switch {
		case a == "--requirepass":
			r.Pass = next
		case strings.HasPrefix(a, "--requirepass="):
			r.Pass = strings.TrimPrefix(a, "--requirepass=")
		case a == "--port":
			r.Port = next
		case strings.HasPrefix(a, "--port="):
			r.Port = strings.TrimPrefix(a, "--port=")
		case a == "--unixsocket":
			r.Socket = next
		case strings.HasPrefix(a, "--unixsocket="):
			r.Socket = strings.TrimPrefix(a, "--unixsocket=")
		case strings.HasSuffix(a, ".conf") && !strings.HasPrefix(a, "-") && r.Conf == "":
			r.Conf = a
		}
	}
	return r
}

// Logs returns the last n lines of stdout+stderr.
func Logs(ctx context.Context, name string, n int) string {
	out, _ := sys.RunCombined(ctx, 15*time.Second, "docker", "logs", "--tail", itoa(n), name)
	return out
}

func Restart(ctx context.Context, name string) error {
	_, err := sys.Run(ctx, 2*time.Minute, "docker", "restart", name)
	return err
}

// HasImage reports whether the image is already on this host (no pull needed).
func HasImage(ctx context.Context, image string) bool {
	_, err := sys.Run(ctx, 10*time.Second, "docker", "image", "inspect", "--format", "{{.Id}}", image)
	return err == nil
}

// RootDir is where Docker keeps images and volumes ("/var/lib/docker" by default).
func RootDir(ctx context.Context) string {
	out, err := sys.Run(ctx, 5*time.Second, "docker", "info", "--format", "{{.DockerRootDir}}")
	if dir := strings.TrimSpace(out); err == nil && dir != "" {
		return dir
	}
	return "/var/lib/docker"
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
