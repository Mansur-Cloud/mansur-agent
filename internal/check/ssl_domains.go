package check

import (
	"context"
	"crypto/tls"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
)

// SSL is checked by the domain, not by a certificate file: the agent opens a TLS
// connection to the domain and reads the certificate the server actually presents.
// That covers every way a certificate can be issued (certbot, Caddy, Traefik, a
// certificate inside a container, a CDN). Domains come from what the server serves:
// nginx server_name, Caddyfile site addresses, Traefik Host() rules in container labels,
// letsencrypt live dirs and the /site checks.

var (
	reServerName  = regexp.MustCompile(`(?m)(?:^|[{;\s])server_name\s+([^;]+);`)
	reTraefikHost = regexp.MustCompile(`Host(?:SNI)?\(([^)]*)\)`)
	reDomain      = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
)

func validDomain(d string) bool {
	d = strings.ToLower(strings.TrimSpace(d))
	return reDomain.MatchString(d) && !strings.HasSuffix(d, ".local") && !strings.HasSuffix(d, ".internal") &&
		!strings.HasSuffix(d, ".localhost") && !strings.HasSuffix(d, ".example") && !strings.HasSuffix(d, ".test")
}

// nginxDomains parses server_name directives (wildcards and regexes are skipped).
func nginxDomains(conf string) []string {
	var out []string
	for _, m := range reServerName.FindAllStringSubmatch(conf, -1) {
		for _, d := range strings.Fields(m[1]) {
			if validDomain(d) {
				out = append(out, strings.ToLower(d))
			}
		}
	}
	return out
}

// caddyDomains takes site addresses: the start of a line before "{", comma/space separated.
func caddyDomains(conf string) []string {
	var out []string
	depth := 0
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if depth == 0 && strings.HasSuffix(line, "{") {
			for _, a := range strings.FieldsFunc(strings.TrimSuffix(line, "{"), func(r rune) bool { return r == ',' || r == ' ' }) {
				a = strings.TrimPrefix(strings.TrimPrefix(a, "https://"), "http://")
				if h, _, err := net.SplitHostPort(a); err == nil {
					a = h
				}
				if validDomain(a) {
					out = append(out, strings.ToLower(a))
				}
			}
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
	}
	return out
}

// traefikDomains reads Host(`a`, `b`) rules from container labels.
func traefikDomains(labels map[string]string) []string {
	var out []string
	for k, v := range labels {
		if !strings.HasPrefix(k, "traefik.") || !strings.HasSuffix(k, ".rule") {
			continue
		}
		for _, m := range reTraefikHost.FindAllStringSubmatch(v, -1) {
			for _, d := range strings.Split(m[1], ",") {
				d = strings.Trim(strings.TrimSpace(d), "`\"'")
				if validDomain(d) {
					out = append(out, strings.ToLower(d))
				}
			}
		}
	}
	return out
}

// Domains returns the domains this server serves over HTTPS, sorted and unique.
// extraURLs are the HTTP checks configured in the control plane (/site).
func Domains(ctx context.Context, extraURLs []string) []string {
	set := map[string]bool{}
	add := func(ds ...string) {
		for _, d := range ds {
			set[d] = true
		}
	}
	for _, dir := range []string{"/etc/nginx/sites-enabled", "/etc/nginx/conf.d"} {
		entries, _ := os.ReadDir(sys.Path(dir))
		for _, e := range entries {
			add(nginxDomains(sys.ReadFile(filepath.Join(dir, e.Name())))...)
		}
	}
	add(caddyDomains(sys.ReadFile("/etc/caddy/Caddyfile"))...)
	live, _ := os.ReadDir(sys.Path("/etc/letsencrypt/live"))
	for _, e := range live {
		if e.IsDir() && validDomain(e.Name()) {
			add(e.Name())
		}
	}
	if docker.Available(ctx) {
		if list, err := docker.List(ctx); err == nil {
			for _, c := range list {
				if c.State == "running" {
					add(traefikDomains(c.Labels)...)
				}
			}
		}
	}
	for _, raw := range extraURLs {
		if u, err := url.Parse(raw); err == nil && u.Scheme == "https" && validDomain(u.Hostname()) {
			add(strings.ToLower(u.Hostname()))
		}
	}
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// CertExpiryByDomain connects with SNI and returns the presented certificate's expiry.
// It tries this machine first (127.0.0.1:443: works before DNS points here and behind a
// CDN), then the domain itself.
func CertExpiryByDomain(ctx context.Context, domain string) (time.Time, error) {
	return certExpiryAt(ctx, domain, "127.0.0.1:443", net.JoinHostPort(domain, "443"))
}

func certExpiryAt(ctx context.Context, domain string, addrs ...string) (time.Time, error) {
	var lastErr error
	for _, addr := range addrs {
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second},
			// expiry is what we read here; chain validity is the HTTP check's job
			Config: &tls.Config{ServerName: domain, InsecureSkipVerify: true}} //nolint:gosec // reading the expiry only
		c, cancel := context.WithTimeout(ctx, 15*time.Second)
		conn, err := d.DialContext(c, "tcp", addr)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		state := conn.(*tls.Conn).ConnectionState()
		_ = conn.Close()
		if len(state.PeerCertificates) == 0 {
			lastErr = errNoCert
			continue
		}
		leaf := state.PeerCertificates[0]
		if leaf.VerifyHostname(domain) != nil {
			// a default certificate for another name: this server does not serve the domain here
			lastErr = errOtherName
			continue
		}
		return leaf.NotAfter, nil
	}
	return time.Time{}, lastErr
}

type sslErr string

func (e sslErr) Error() string { return string(e) }

const (
	errNoCert    = sslErr("no certificate presented")
	errOtherName = sslErr("certificate is for another name")
)
