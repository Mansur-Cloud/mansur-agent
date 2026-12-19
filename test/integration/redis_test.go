//go:build integration

package integration

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/backup"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

// Redis dumps for the ways people run it in Docker. A password given only as --requirepass
// broke the dump on a real server (2026-12-19: "cat: read error: Is a directory").
func TestRedisDump(t *testing.T) {
	ctx := context.Background()
	image := os.Getenv("REDIS_IMAGE")
	if image == "" {
		image = "redis:7-alpine"
	}
	conf := filepath.Join(t.TempDir(), "redis.conf")
	if err := os.WriteFile(conf, []byte("requirepass \"s3cret\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := map[string][]string{
		"conf":        {"-v", conf + ":/usr/local/etc/redis/redis.conf:ro", image, "redis-server", "/usr/local/etc/redis/redis.conf"},
		"plain":       {image},
		"requirepass": {image, "redis-server", "--requirepass", "s3cret"},
		"env":         {"-e", "REDIS_PASSWORD=s3cret", image, "sh", "-c", `exec redis-server --requirepass "$REDIS_PASSWORD"`},
	}
	// a dump that fails leaves no file behind
	t.Run("failed-leaves-nothing", func(t *testing.T) {
		dir := t.TempDir()
		s := protocol.Source{Kind: protocol.SourceRedis, Container: "mansur-it-no-such-container"}
		if err := backup.Dump(ctx, s, dir); err == nil {
			t.Fatal("dump of a missing container succeeded")
		}
		if _, err := os.Stat(filepath.Join(dir, backup.DumpFileName(s))); !os.IsNotExist(err) {
			t.Fatalf("failed dump left a file: %v", err)
		}
	})
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			c := "mansur-it-redis-" + name
			_ = exec.CommandContext(ctx, "docker", "rm", "-f", c).Run()
			if out, err := exec.CommandContext(ctx, "docker", append([]string{"run", "-d", "--name", c}, args...)...).CombinedOutput(); err != nil {
				t.Fatalf("docker run: %v %s", err, out)
			}
			t.Cleanup(func() { _ = exec.CommandContext(ctx, "docker", "rm", "-f", c).Run() })
			auth := ""
			if name != "plain" {
				auth = "REDISCLI_AUTH=s3cret "
			}
			for i := 0; i < 30; i++ {
				out, _ := exec.CommandContext(ctx, "docker", "exec", c, "sh", "-c", auth+"redis-cli SET k v").CombinedOutput()
				if strings.Contains(string(out), "OK") {
					break
				}
				time.Sleep(300 * time.Millisecond)
			}
			dir := t.TempDir()
			s := protocol.Source{Kind: protocol.SourceRedis, Container: c}
			if err := backup.Dump(ctx, s, dir); err != nil {
				t.Fatalf("dump: %v", err)
			}
			b, err := os.ReadFile(filepath.Join(dir, backup.DumpFileName(s)))
			if err != nil || !strings.HasPrefix(string(b), "REDIS") {
				t.Fatalf("not an RDB file (%d bytes): %v", len(b), err)
			}
		})
	}
}
