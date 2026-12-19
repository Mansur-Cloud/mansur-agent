package check

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

func fakeRoot(t *testing.T, files map[string]string) {
	t.Helper()
	root := t.TempDir()
	for p, content := range files {
		full := filepath.Join(root, p)
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sys.Root = root
	t.Cleanup(func() { sys.Root = "" })
}

func ids(fs []protocol.Finding) map[string]bool {
	m := map[string]bool{}
	for _, f := range fs {
		m[f.ID] = true
	}
	return m
}

func TestSSHRootPassword(t *testing.T) {
	fakeRoot(t, map[string]string{"/etc/ssh/sshd_config": "PermitRootLogin yes\n#PasswordAuthentication no\n"})
	if !ids(checkSSH(&Env{Ctx: context.Background()}))["ssh.root_password"] {
		t.Error("root login with password not detected")
	}
	// drop-in wins (first value), as on Ubuntu with Include at the top
	fakeRoot(t, map[string]string{
		"/etc/ssh/sshd_config":                 "PermitRootLogin yes\nPasswordAuthentication yes\n",
		"/etc/ssh/sshd_config.d/50-cloud.conf": "PasswordAuthentication no\n",
	})
	if fs := checkSSH(&Env{Ctx: context.Background()}); len(fs) != 0 {
		t.Errorf("hardened config flagged: %+v", fs)
	}
}

func TestExposedDatabasePorts(t *testing.T) {
	// 0.0.0.0:5432 LISTEN and 127.0.0.1:6379 LISTEN
	tcp := "  sl  local_address rem_address   st\n" +
		"   0: 00000000:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000\n" +
		"   1: 0100007F:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000\n"
	fakeRoot(t, map[string]string{"/proc/net/tcp": tcp})
	e := &Env{Containers: []docker.Container{{Name: "mongo", Ports: []docker.Port{{HostIP: "0.0.0.0", HostPort: "27017"}}}}}
	fs := checkExposedPorts(e)
	if len(fs) != 1 || fs[0].Severity != protocol.SevCrit {
		t.Fatalf("got %+v", fs)
	}
	for _, want := range []string{"PostgreSQL (5432)", "MongoDB (27017, контейнер mongo)"} {
		if !contains(fs[0].Detail, want) {
			t.Errorf("detail %q misses %q", fs[0].Detail, want)
		}
	}
	if contains(fs[0].Detail, "Redis") {
		t.Error("localhost-only Redis flagged")
	}
}

func TestSecretsInWebRoot(t *testing.T) {
	fakeRoot(t, map[string]string{
		"/etc/nginx/sites-enabled/shop": "server { root /srv/shop/public; }",
		"/srv/shop/public/index.html":   "<html>",
		"/srv/shop/public/.env":         "STRIPE_KEY=sk_live",
	})
	if !ids(checkExposedSecrets(&Env{}))["web.secrets_exposed"] {
		t.Error(".env in web root not detected")
	}
}

func TestNoBackups(t *testing.T) {
	fakeRoot(t, map[string]string{"/etc/crontab": "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n"})
	if !ids(checkBackups(&Env{Now: time.Now()}))["backup.none"] {
		t.Error("missing backups not detected")
	}
	fakeRoot(t, map[string]string{"/etc/cron.d/db": "0 3 * * * root pg_dump shop > /root/shop.sql\n"})
	got := ids(checkBackups(&Env{Now: time.Now()}))
	if got["backup.none"] || !got["backup.untested"] {
		t.Errorf("cron backup: %v", got)
	}
}

func TestScore(t *testing.T) {
	fs := []protocol.Finding{{Severity: protocol.SevCrit}, {Severity: protocol.SevWarn}, {Severity: protocol.SevInfo}}
	if s := Score(fs); s != 70 {
		t.Errorf("score %d", s)
	}
	many := make([]protocol.Finding, 10)
	for i := range many {
		many[i].Severity = protocol.SevCrit
	}
	if Score(many) != 0 {
		t.Error("score must not go below 0")
	}
}

func contains(s, sub string) bool { return len(s) >= len(sub) && (s == sub || indexOf(s, sub) >= 0) }

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// A certificate set directly in nginx (not certbot) was invisible to the expiry check
// (found on a real server 2026-12-19).
func TestCertFilesFromNginx(t *testing.T) {
	fakeRoot(t, map[string]string{
		"/etc/nginx/sites-enabled/shop": "server {\n ssl_certificate /etc/ssl/shop/fullchain.crt;\n ssl_certificate_key /etc/ssl/shop/key.pem;\n}\n" +
			"server { ssl_certificate /etc/ssl/certs/ssl-cert-snakeoil.pem; }\n" +
			"server { ssl_certificate /etc/letsencrypt/live/a.ru/fullchain.pem; }\n",
		"/etc/ssl/shop/fullchain.crt":          "x",
		"/etc/letsencrypt/live/a.ru/cert.pem":  "x",
		"/etc/ssl/certs/ssl-cert-snakeoil.pem": "x",
	})
	got := map[string]bool{}
	for _, f := range CertFiles() {
		got[strings.TrimPrefix(f, sys.Root)] = true
	}
	if !got["/etc/ssl/shop/fullchain.crt"] || !got["/etc/letsencrypt/live/a.ru/cert.pem"] || len(got) != 2 {
		t.Fatalf("cert files: %v", got)
	}
}
