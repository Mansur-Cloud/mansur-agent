package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/client"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

// The config is trusted like a command: signed by the pinned key, for this server, fresh.
func TestConfigMustBeSigned(t *testing.T) {
	a, priv := testAgent(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	body, _ := json.Marshal(protocol.AgentConfig{Version: "v2", Mode: protocol.ModeFull, Backup: protocol.BackupConfig{Repository: "s3:x/a1/s7"}})

	type resp struct {
		body     []byte
		key      ed25519.PrivateKey
		server   int64
		signedAt time.Time
		unsigned bool
	}
	var cur resp
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !cur.unsigned {
			ts := cur.signedAt.Unix()
			sig := ed25519.Sign(cur.key, protocol.ConfigSigningPayload(cur.server, ts, body))
			w.Header().Set(protocol.HeaderSignature, base64.StdEncoding.EncodeToString(sig))
			w.Header().Set(protocol.HeaderSignedAt, strconv.FormatInt(ts, 10))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(cur.body)
	}))
	defer srv.Close()
	a.Client = client.New(srv.URL, "k", "test")

	tampered := append([]byte(nil), body...)
	tampered[len(tampered)-2] = ' '
	refused := map[string]resp{
		"unsigned":     {body: body, unsigned: true},
		"foreign key":  {body: body, key: other, server: 7, signedAt: time.Now()},
		"other server": {body: body, key: priv, server: 8, signedAt: time.Now()},
		"old":          {body: body, key: priv, server: 7, signedAt: time.Now().Add(-2 * time.Hour)},
		"tampered":     {body: tampered, key: priv, server: 7, signedAt: time.Now()},
	}
	for name, r := range refused {
		cur = r
		a.refreshConfig(context.Background())
		if a.Config().Version == "v2" {
			t.Fatalf("%s: config applied", name)
		}
	}
	cur = resp{body: body, key: priv, server: 7, signedAt: time.Now()}
	a.refreshConfig(context.Background())
	if c := a.Config(); c.Version != "v2" || c.Backup.Repository != "s3:x/a1/s7" {
		t.Fatalf("signed config not applied: %+v", c)
	}
}
