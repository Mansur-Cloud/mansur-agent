package check

import (
	"bufio"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

// A shared report is public: facts carry settings and counts, never container names or
// paths, which stay in Detail (stripped before upload).
func TestFactsArePublic(t *testing.T) {
	tcp := "  sl  local_address rem_address   st\n" +
		"   0: 00000000:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000\n"
	fakeRoot(t, map[string]string{
		"/proc/net/tcp":                 tcp,
		"/etc/ssh/sshd_config":          "PermitRootLogin yes\n",
		"/etc/nginx/sites-enabled/shop": "server { root /srv/secret-shop/public; }",
		"/srv/secret-shop/public/.env":  "KEY=1",
	})
	e := &Env{Ctx: context.Background(), Now: time.Now(), HasDocker: true, Containers: []docker.Container{
		{Name: "secret-db", State: "running", Ports: []docker.Port{{HostIP: "0.0.0.0", HostPort: "27017"}}},
		{Name: "secret-api", State: "restarting", RestartPolicy: "always"},
	}}
	var fs []protocol.Finding
	for _, c := range []func(*Env) []protocol.Finding{checkExposedPorts, checkSSH, checkExposedSecrets, checkRestartPolicy, checkContainers} {
		fs = append(fs, c(e)...)
	}
	if len(fs) != 5 {
		t.Fatalf("want 5 findings, got %+v", fs)
	}
	shared, _ := json.Marshal(ShareableFindings(fs))
	for _, secret := range []string{"secret-db", "secret-api", "secret-shop", "/srv"} {
		if strings.Contains(string(shared), secret) {
			t.Errorf("shared findings leak %q: %s", secret, shared)
		}
	}
	for _, f := range fs {
		if len(f.Facts) == 0 {
			t.Errorf("%s has no facts", f.ID)
		}
	}
	if !strings.Contains(string(shared), "PermitRootLogin yes") || !strings.Contains(string(shared), "MongoDB :27017") {
		t.Errorf("facts lost: %s", shared)
	}
}

// Run reports every check, passed and skipped ones included.
func TestRunListsAllChecks(t *testing.T) {
	fakeRoot(t, map[string]string{"/etc/os-release": "PRETTY_NAME=\"Test\"\nID=alpine\n"})
	r := Run(context.Background())
	if len(r.Checks) != len(All()) {
		t.Fatalf("checks: %d of %d", len(r.Checks), len(All()))
	}
	status := map[string]string{}
	for _, c := range r.Checks {
		if c.Title == "" || c.Group == "" {
			t.Errorf("check %s without title or group", c.ID)
		}
		status[c.ID] = c.Status
	}
	if status["autoupdates"] != protocol.CheckSkip || status["ssh"] != protocol.CheckSkip {
		t.Errorf("not applicable checks must be skipped: %v", status)
	}
	if status["backup"] != protocol.CheckFail {
		t.Errorf("no backups must fail: %v", status)
	}
	fails := 0
	for _, c := range r.Checks {
		if c.Status == protocol.CheckFail {
			fails++
		}
	}
	if fails == 0 || len(r.Findings) < fails {
		t.Errorf("fails %d, findings %d", fails, len(r.Findings))
	}
}

// Both questions read one terminal: the answer to the second is not lost when typed ahead,
// and only 1 and 2 count as an answer.
func TestAskOwner(t *testing.T) {
	for input, want := range map[string]string{
		"y\n1\n": protocol.OwnerSelf, "y\n2\n": protocol.OwnerClient, "y\n 2 \n": protocol.OwnerClient,
		"y\n\n": "", "y\nда\n": "", "y\n": "",
	} {
		in, out := bufio.NewReader(strings.NewReader(input)), &strings.Builder{}
		if !AskConsent(in, out) {
			t.Fatalf("%q: no consent", input)
		}
		if got := AskOwner(in, out); got != want {
			t.Errorf("%q: got %q, want %q", input, got, want)
		}
	}
}
