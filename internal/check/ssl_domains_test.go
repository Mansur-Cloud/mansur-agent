package check

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func TestNginxDomains(t *testing.T) {
	conf := `server { listen 443 ssl; server_name shop.ru www.shop.ru *.shop.ru _; }
server {
    server_name api.shop.ru localhost;
}`
	if got, want := nginxDomains(conf), []string{"shop.ru", "www.shop.ru", "api.shop.ru"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v want %v", got, want)
	}
}

func TestCaddyDomains(t *testing.T) {
	conf := `{
	email admin@shop.ru
}
shop.ru, www.shop.ru {
	reverse_proxy app:8080
	handle /x {
		respond "hi"
	}
}
https://api.shop.ru:443 {
	reverse_proxy api:9000
}
:8080 {
	respond "local"
}`
	if got, want := caddyDomains(conf), []string{"shop.ru", "www.shop.ru", "api.shop.ru"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v want %v", got, want)
	}
}

func TestTraefikDomains(t *testing.T) {
	labels := map[string]string{
		"traefik.http.routers.web.rule": "Host(`shop.ru`) || Host(`www.shop.ru`) && PathPrefix(`/`)",
		"traefik.http.routers.api.rule": "Host(`api.shop.ru`, `api2.shop.ru`)",
		"traefik.tcp.routers.db.rule":   "HostSNI(`db.shop.ru`)",
		"traefik.http.routers.web.tls":  "true",
		"com.docker.compose.project":    "shop",
		"traefik.http.routers.loc.rule": "Host(`app.localhost`)",
	}
	got := traefikDomains(labels)
	sort.Strings(got)
	want := []string{"api.shop.ru", "api2.shop.ru", "db.shop.ru", "shop.ru", "www.shop.ru"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v want %v", got, want)
	}
}

func TestCertExpiryAt(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")
	// the httptest certificate is issued for example.com
	until, err := certExpiryAt(context.Background(), "example.com", "127.0.0.1:1", addr)
	if err != nil || !until.Equal(srv.Certificate().NotAfter) {
		t.Fatalf("expiry: %v %v", until, err)
	}
	if _, err := certExpiryAt(context.Background(), "shop.ru", addr); !errors.Is(err, errOtherName) {
		t.Errorf("certificate for another name accepted: %v", err)
	}
}
