package backup

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
)

func TestSiteRoots(t *testing.T) {
	root := t.TempDir()
	old := sys.Root
	sys.Root = root
	t.Cleanup(func() { sys.Root = old })
	write := func(p, content string) {
		t.Helper()
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Laravel-style: nginx root is public/, uploads live next to it
	write("/etc/nginx/sites-enabled/shop", "server {\n  listen 443 ssl;\n  root /var/www/shop/public;\n}\n")
	write("/var/www/shop/public/index.php", "<?php")
	write("/var/www/shop/storage/app/upload.jpg", "x")
	// distro placeholder: not a site
	write("/var/www/html/index.nginx-debian.html", "<h1>Welcome to nginx!</h1>")
	// a static site with one page is a site
	write("/srv/www/blog/index.html", "<h1>My blog</h1>")
	// Caddy root outside /var/www
	write("/etc/caddy/Caddyfile", "example.com {\n\troot * /opt/landing\n\tfile_server\n}\n")
	write("/opt/landing/index.html", "<h1>Landing</h1>")
	// a root with a variable is not a path
	write("/etc/nginx/conf.d/x.conf", "server { root $document_root; }")

	got := siteRoots()
	want := []string{"/opt/landing", "/srv/www/blog", "/var/www/shop"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
