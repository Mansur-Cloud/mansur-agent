// Package client is the agent's HTTP client for the control plane. Outbound HTTPS only.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

type Client struct {
	API       string
	AgentKey  string
	UserAgent string
	HTTP      *http.Client
}

func New(api, key, version string) *Client {
	return &Client{API: strings.TrimRight(api, "/"), AgentKey: key, UserAgent: "mansur-agent/" + version,
		HTTP: &http.Client{Timeout: 45 * time.Second}}
}

type HTTPError struct {
	Code int
	Body string
}

func (e *HTTPError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Code, e.Body) }

func (c *Client) do(ctx context.Context, method, path string, in, out any, hdr map[string]string) (*http.Response, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.API+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.AgentKey != "" {
		req.Header.Set("Authorization", "Agent "+c.AgentKey)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return resp, nil
	}
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return resp, &HTTPError{Code: resp.StatusCode, Body: strings.TrimSpace(string(b))}
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return resp, err
		}
	}
	return resp, nil
}

func (c *Client) Enroll(ctx context.Context, req protocol.EnrollRequest) (*protocol.EnrollResponse, error) {
	var out protocol.EnrollResponse
	_, err := c.do(ctx, http.MethodPost, "/v1/agent/enroll", req, &out, nil)
	return &out, err
}

func (c *Client) Heartbeat(ctx context.Context, hb protocol.Heartbeat) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/agent/heartbeat", hb, nil, nil)
	return err
}

func (c *Client) Commands(ctx context.Context, wait time.Duration) ([]protocol.Command, error) {
	var out protocol.CommandsResponse
	_, err := c.do(ctx, http.MethodGet, fmt.Sprintf("/v1/agent/commands?wait=%d", int(wait.Seconds())), nil, &out, nil)
	return out.Commands, err
}

func (c *Client) Result(ctx context.Context, id int64, res protocol.CommandResult) error {
	_, err := c.do(ctx, http.MethodPost, fmt.Sprintf("/v1/agent/commands/%d/result", id), res, nil, nil)
	return err
}

func (c *Client) Events(ctx context.Context, events []protocol.Event) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/agent/events", protocol.EventsRequest{Events: events}, nil, nil)
	return err
}

// Uninstalled tells the control plane that `mansur uninstall` is removing the agent,
// so the server leaves the list at once instead of raising "server unreachable".
func (c *Client) Uninstalled(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/agent/uninstall", nil, nil, nil)
	return err
}

// SignedConfig is the raw config response: the agent verifies the signature over Body
// (protocol.VerifyConfig) before it decodes and uses it.
type SignedConfig struct {
	Body      []byte
	Signature string
	SignedAt  string
}

// Config returns nil when unchanged (ETag).
func (c *Client) Config(ctx context.Context, version string) (*SignedConfig, error) {
	var raw json.RawMessage
	hdr := map[string]string{}
	if version != "" {
		hdr["If-None-Match"] = `"` + version + `"`
	}
	resp, err := c.do(ctx, http.MethodGet, "/v1/agent/config", nil, &raw, hdr)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotModified {
		return nil, nil
	}
	return &SignedConfig{Body: raw, Signature: resp.Header.Get(protocol.HeaderSignature), SignedAt: resp.Header.Get(protocol.HeaderSignedAt)}, nil
}
