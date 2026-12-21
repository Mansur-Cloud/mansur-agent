package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Mansur-Cloud/mansur-agent/internal/state"
)

// A reinstall (`mansur connect` again) writes a new key while the old process runs with the
// revoked one. On 401 the agent must notice the new key on disk and restart, not loop forever
// (found on a real server 2026-12-19).
func TestIdentityReplacedAfterReconnect(t *testing.T) {
	old := state.EtcDir
	state.EtcDir = t.TempDir()
	t.Cleanup(func() { state.EtcDir = old })

	id := &state.Identity{API: "https://api.example", ServerID: 1, AgentKey: "ma_old"}
	if err := state.SaveIdentity(id); err != nil {
		t.Fatal(err)
	}
	a := &Agent{ID: id}
	if a.identityReplaced() {
		t.Fatal("same key on disk: must not restart")
	}
	if err := state.SaveIdentity(&state.Identity{API: "https://api.example", ServerID: 2, AgentKey: "ma_new"}); err != nil {
		t.Fatal(err)
	}
	if !a.identityReplaced() {
		t.Fatal("new key on disk: must restart")
	}
	if err := os.Remove(filepath.Join(state.EtcDir, "agent.yaml")); err != nil {
		t.Fatal(err)
	}
	if !a.identityReplaced() {
		t.Fatal("agent.yaml removed (uninstall): must exit")
	}
}
