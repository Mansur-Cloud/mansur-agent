package check

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// findingIDs reads every f("<id>", ...) call from the checks source.
func findingIDs(t *testing.T) map[string]bool {
	t.Helper()
	src, err := os.ReadFile("checks.go")
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, m := range regexp.MustCompile(`\bf\("([a-z0-9_.]+)"`).FindAllStringSubmatch(string(src), -1) {
		ids[m[1]] = true
	}
	return ids
}

// docIDs are the "Как исправить" pages that exist on the site: mansur-server
// deploy/landing/docs/<id>/index.html. A new check needs its page there first,
// otherwise every report with it links to a 404 (it did for all of them until 2026-12-20).
var docIDs = []string{
	"backup.none", "backup.same_disk", "backup.stale", "backup.untested",
	"disk.full", "disk.high",
	"docker.logs_huge", "docker.logs_rotation", "docker.restart_policy", "docker.unhealthy",
	"mem.no_swap", "mem.oom",
	"net.db_exposed",
	"sec.autoupdates", "sec.fail2ban", "sec.firewall",
	"ssh.password_auth", "ssh.root_password",
	"ssl.expired", "ssl.expiring",
	"sys.reboot_required",
	"web.secrets_exposed",
}

func TestDocIDs(t *testing.T) {
	have := map[string]bool{}
	for _, id := range docIDs {
		have[id] = true
	}
	var missing []string
	for id := range findingIDs(t) {
		if !have[id] {
			missing = append(missing, id)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("no page on the site for %s: add deploy/landing/docs/<id>/ in mansur-server, then the id to docIDs", strings.Join(missing, ", "))
	}
}

// What the installed agent closes by itself. Anything else only gets an alert or an
// instruction, so check must not count it in "Mansur закроет сам N".
var autoFixed = map[string]bool{
	"backup.none": true, "backup.stale": true, "backup.same_disk": true, "backup.untested": true,
	"sec.autoupdates": true, "sec.fail2ban": true, "sec.firewall": true, // «Защита» в боте и кабинете
	"docker.restart_policy": true, "docker.unhealthy": true, // автоперезапуск упавших и unhealthy
}

func TestAutoFixable(t *testing.T) {
	src, _ := os.ReadFile("checks.go")
	calls := regexp.MustCompile(`(?s)\bf\("([a-z0-9_.]+)".*?, (true|false)\)[)},\s]`).FindAllStringSubmatch(string(src), -1)
	if len(calls) != len(findingIDs(t))+countDup(calls) {
		t.Fatalf("parsed %d f() calls, ids %d", len(calls), len(findingIDs(t)))
	}
	for _, m := range calls {
		if got := m[2] == "true"; got != autoFixed[m[1]] {
			t.Errorf("%s: autofix=%v, the agent fixes it itself: %v", m[1], got, autoFixed[m[1]])
		}
	}
}

func countDup(calls [][]string) int {
	seen, d := map[string]bool{}, 0
	for _, m := range calls {
		if seen[m[1]] {
			d++
		}
		seen[m[1]] = true
	}
	return d
}

func TestProblemsPlural(t *testing.T) {
	for n, want := range map[int]string{1: "1 проблему", 2: "2 проблемы", 4: "4 проблемы", 5: "5 проблем", 11: "11 проблем", 12: "12 проблем", 21: "21 проблему", 22: "22 проблемы"} {
		if got := problems(n); got != want {
			t.Errorf("problems(%d) = %q, want %q", n, got, want)
		}
	}
}
