// Package docker talks to Docker through its CLI. The CLI is always present where
// Docker is, and this keeps the agent free of the large Docker SDK (ADR-010).
package docker

import (
	"context"
	"encoding/json"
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
		Image  string            `json:"Image"`
		Env    []string          `json:"Env"`
		Labels map[string]string `json:"Labels"`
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
			ExitCode: r.State.ExitCode, RestartPolicy: r.HostConfig.RestartPolicy.Name, Env: r.Config.Env, Mounts: r.Mounts,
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

// Logs returns the last n lines of stdout+stderr.
func Logs(ctx context.Context, name string, n int) string {
	out, _ := sys.RunCombined(ctx, 15*time.Second, "docker", "logs", "--tail", itoa(n), name)
	return out
}

func Restart(ctx context.Context, name string) error {
	_, err := sys.Run(ctx, 2*time.Minute, "docker", "restart", name)
	return err
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
