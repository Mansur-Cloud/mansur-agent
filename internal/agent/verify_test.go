package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/state"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

func testAgent(t *testing.T) (*Agent, ed25519.PrivateKey) {
	t.Helper()
	state.VarDir = t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	a, err := New("test", &state.Identity{API: "http://x", ServerID: 7, AgentKey: "k", CommandPublicKey: base64.StdEncoding.EncodeToString(pub)})
	if err != nil {
		t.Fatal(err)
	}
	return a, priv
}

func signed(priv ed25519.PrivateKey, c protocol.Command) protocol.Command {
	c.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, protocol.SigningPayload(c)))
	return c
}

func TestVerifyCommand(t *testing.T) {
	a, priv := testAgent(t)
	now := time.Now().UTC().Truncate(time.Second)
	good := protocol.Command{ID: 1, ServerID: 7, Kind: protocol.CmdBackupRun, Args: json.RawMessage(`{}`), IssuedAt: now, ExpiresAt: now.Add(time.Hour)}

	if err := a.Verify(signed(priv, good)); err != nil {
		t.Fatalf("valid command rejected: %v", err)
	}

	_, other, _ := ed25519.GenerateKey(rand.Reader)
	cases := map[string]protocol.Command{}
	cases["foreign key"] = signed(other, good)
	tampered := signed(priv, good)
	tampered.Args = json.RawMessage(`{"trigger":"x"}`)
	cases["tampered args"] = tampered
	wrongServer := good
	wrongServer.ServerID = 8
	cases["other server"] = signed(priv, wrongServer)
	expired := good
	expired.ExpiresAt = now.Add(-time.Minute)
	cases["expired"] = signed(priv, expired)
	shell := good
	shell.Kind = "shell.exec"
	cases["not in the closed list"] = signed(priv, shell)

	for name, c := range cases {
		if err := a.Verify(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// replay: the same id is refused after execution
	res := a.execute(t.Context(), signed(priv, protocol.Command{ID: 2, ServerID: 7, Kind: protocol.CmdConfigApply,
		Args: json.RawMessage(`{"version":"v1","mode":"full"}`), IssuedAt: now, ExpiresAt: now.Add(time.Hour)}))
	if !res.OK {
		t.Fatalf("config.apply failed: %s", res.Error)
	}
	again := a.execute(t.Context(), signed(priv, protocol.Command{ID: 2, ServerID: 7, Kind: protocol.CmdConfigApply,
		Args: json.RawMessage(`{"version":"v1","mode":"full"}`), IssuedAt: now, ExpiresAt: now.Add(time.Hour)}))
	if again.OK {
		t.Error("replayed command accepted")
	}
}

func TestObserveModeRefusesChanges(t *testing.T) {
	a, priv := testAgent(t)
	a.setConfig(protocol.AgentConfig{Mode: protocol.ModeObserve})
	now := time.Now().UTC()
	res := a.execute(t.Context(), signed(priv, protocol.Command{ID: 3, ServerID: 7, Kind: protocol.CmdServiceRestart,
		Args: json.RawMessage(`{"container":"x"}`), IssuedAt: now, ExpiresAt: now.Add(time.Hour)}))
	if res.OK {
		t.Error("observe mode executed a restart")
	}
}

func TestMain(m *testing.M) {
	dir, _ := os.MkdirTemp("", "audit")
	auditPath(dir)
	os.Exit(m.Run())
}
