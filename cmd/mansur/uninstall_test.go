package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Mansur-Cloud/mansur-agent/internal/client"
)

// `mansur uninstall` tells the control plane with the agent key; a failure is explained, not fatal.
func TestReportUninstall(t *testing.T) {
	var gotPath, gotAuth string
	status := http.StatusNoContent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.Method+" "+r.URL.Path, r.Header.Get("Authorization")
		w.WriteHeader(status)
	}))
	defer srv.Close()

	var out bytes.Buffer
	reportUninstall(context.Background(), client.New(srv.URL, "ma_test", "test"), &out)
	if gotPath != "POST /v1/agent/uninstall" || gotAuth != "Agent ma_test" {
		t.Fatalf("request: %q auth %q", gotPath, gotAuth)
	}
	if !strings.Contains(out.String(), "убран из списка") {
		t.Fatalf("ok output: %q", out.String())
	}

	// already disconnected from the bot: the key is revoked, nothing to say
	status = http.StatusUnauthorized
	out.Reset()
	reportUninstall(context.Background(), client.New(srv.URL, "ma_test", "test"), &out)
	if out.Len() != 0 {
		t.Fatalf("401 output: %q", out.String())
	}

	// control plane unreachable: tell how to disconnect by hand
	status = http.StatusBadGateway
	out.Reset()
	reportUninstall(context.Background(), client.New(srv.URL, "ma_test", "test"), &out)
	if !strings.Contains(out.String(), "Отключить сервер") {
		t.Fatalf("error output: %q", out.String())
	}
}
