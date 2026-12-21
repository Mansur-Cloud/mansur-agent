// Package sys holds small helpers to inspect the host: commands, files, memory, disks.
package sys

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

// Root lets tests point file reads at a fake filesystem.
var Root = ""

func Path(p string) string { return Root + p }

func ReadFile(p string) string {
	b, err := os.ReadFile(Path(p))
	if err != nil {
		return ""
	}
	return string(b)
}

func Exists(p string) bool {
	_, err := os.Stat(Path(p))
	return err == nil
}

// Run executes a command with a timeout and returns trimmed stdout.
func Run(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = strings.TrimSpace(out.String())
		}
		return strings.TrimSpace(out.String()), fmt.Errorf("%s: %w: %s", name, err, Tail(msg, 500))
	}
	return strings.TrimSpace(out.String()), nil
}

func Has(bin string) bool {
	_, err := exec.LookPath(bin)
	return err == nil
}

func Tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

// OSRelease returns PRETTY_NAME, ID, VERSION_ID.
func OSRelease() (pretty, id, version string) {
	for _, line := range strings.Split(ReadFile("/etc/os-release"), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"`)
		switch k {
		case "PRETTY_NAME":
			pretty = v
		case "ID":
			id = v
		case "VERSION_ID":
			version = v
		}
	}
	if pretty == "" {
		pretty = runtime.GOOS
	}
	return
}

// MemInfo returns /proc/meminfo values in kB.
func MemInfo() map[string]int64 {
	m := map[string]int64{}
	sc := bufio.NewScanner(strings.NewReader(ReadFile("/proc/meminfo")))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 {
			v, _ := strconv.ParseInt(f[1], 10, 64)
			m[strings.TrimSuffix(f[0], ":")] = v
		}
	}
	return m
}

type DiskUsage struct {
	Mount      string
	TotalBytes uint64
	FreeBytes  uint64
	UsedPct    float64
}

func Disk(mount string) (DiskUsage, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(mount, &st); err != nil {
		return DiskUsage{}, err
	}
	total := st.Blocks * uint64(st.Bsize)
	free := st.Bavail * uint64(st.Bsize)
	used := total - st.Bfree*uint64(st.Bsize)
	pct := 0.0
	if used+free > 0 {
		pct = float64(used) / float64(used+free) * 100
	}
	return DiskUsage{Mount: mount, TotalBytes: total, FreeBytes: free, UsedPct: pct}, nil
}

// Mounts returns real filesystems worth watching (/, /var, data disks).
func Mounts() []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(ReadFile("/proc/mounts"), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		dev, mnt, fs := f[0], f[1], f[2]
		if !strings.HasPrefix(dev, "/dev/") || strings.HasPrefix(mnt, "/var/lib/docker") || strings.HasPrefix(mnt, "/snap") ||
			strings.HasPrefix(mnt, "/boot") || fs == "squashfs" || seen[dev] {
			continue
		}
		seen[dev] = true
		out = append(out, mnt)
	}
	if len(out) == 0 {
		out = []string{"/"}
	}
	return out
}

// DeviceOf returns the device id of the filesystem holding path.
func DeviceOf(path string) (uint64, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return 0, err
	}
	return st.Dev, nil
}

func Uptime() time.Duration {
	f := strings.Fields(ReadFile("/proc/uptime"))
	if len(f) == 0 {
		return 0
	}
	s, _ := strconv.ParseFloat(f[0], 64)
	return time.Duration(s) * time.Second
}

// Fingerprint describes the server (protocol.Fingerprint). Containers are filled by the caller.
func Fingerprint(agentVersion string) protocol.Fingerprint {
	host, _ := os.Hostname()
	pretty, _, _ := OSRelease()
	kernel := strings.TrimSpace(ReadFile("/proc/sys/kernel/osrelease"))
	mem := MemInfo()["MemTotal"] / 1024
	var diskGB int64
	if d, err := Disk("/"); err == nil {
		diskGB = int64(d.TotalBytes >> 30)
	}
	tz := strings.TrimSpace(ReadFile("/etc/timezone"))
	if tz == "" {
		if l, err := os.Readlink("/etc/localtime"); err == nil {
			_, tz, _ = strings.Cut(l, "zoneinfo/")
		}
	}
	return protocol.Fingerprint{Hostname: host, OS: pretty, Kernel: kernel, Arch: runtime.GOARCH, CPUs: runtime.NumCPU(),
		MemoryMB: mem, DiskTotalGB: diskGB, AgentVersion: agentVersion, Timezone: tz, Containers: []protocol.Container{},
		MachineID: MachineID(ReadFile("/etc/machine-id"))}
}

// MachineID hashes the systemd machine id. The raw id is meant to stay on the machine
// (machine-id(5)), so only a salted hash leaves it. Empty when there is none.
func MachineID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("mansur-machine:" + raw))
	return hex.EncodeToString(sum[:16])
}

// RunCombined returns stdout and stderr together (docker logs writes to both).
func RunCombined(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}
