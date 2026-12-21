package backup

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
)

var (
	nginxRootRe = regexp.MustCompile(`(?m)(?:^|[{;]|\s)root\s+([^;\s]+)\s*;`)
	caddyRootRe = regexp.MustCompile(`(?m)^\s*root\s+(?:\S+\s+)?(/\S+)\s*$`)
)

// defaultPages are what distros put into an empty web root.
var defaultPages = map[string]bool{"index.nginx-debian.html": true, "50x.html": true}

// placeholder: an index.html that is the web server's welcome page, not a site.
func placeholder(path string) bool {
	b := sys.ReadFile(path)
	return strings.Contains(b, "Welcome to nginx") || strings.Contains(b, "Apache2 Default Page") ||
		strings.Contains(b, "Apache2 Ubuntu Default Page") || strings.Contains(b, "It works!")
}

// siteRoots finds website files served from the host (not Docker): the roots of nginx and
// Caddy sites and the projects under /var/www and /srv/www. Found missing on a real server
// (2026-12-19): only the nginx config was backed up, not the site and its uploads.
// A root like /var/www/app/public becomes /var/www/app: uploads and .env live next to it.
func siteRoots() []string {
	found := map[string]bool{}
	add := func(p string) {
		p = filepath.Clean(strings.Trim(p, `"'`))
		if !filepath.IsAbs(p) || strings.Contains(p, "$") || isSystemPath(p) {
			return
		}
		switch filepath.Base(p) {
		case "public", "public_html", "dist", "build", "web", "htdocs", "www":
			if parent := filepath.Dir(p); parent != "/var/www" && parent != "/srv/www" && parent != "/srv" && parent != "/" {
				p = parent
			}
		}
		if fi, err := os.Stat(sys.Path(p)); err != nil || !fi.IsDir() || onlyDefaultPage(p) {
			return
		}
		found[p] = true
	}
	for _, dir := range []string{"/etc/nginx/sites-enabled", "/etc/nginx/conf.d"} {
		entries, _ := os.ReadDir(sys.Path(dir))
		for _, e := range entries {
			for _, m := range nginxRootRe.FindAllStringSubmatch(sys.ReadFile(filepath.Join(dir, e.Name())), -1) {
				add(m[1])
			}
		}
	}
	for _, m := range caddyRootRe.FindAllStringSubmatch(sys.ReadFile("/etc/caddy/Caddyfile"), -1) {
		add(m[1])
	}
	for _, base := range []string{"/var/www", "/srv/www"} {
		entries, _ := os.ReadDir(sys.Path(base))
		for _, e := range entries {
			if e.IsDir() {
				add(filepath.Join(base, e.Name()))
			}
		}
	}
	// keep the outermost directory only
	var out []string
	for p := range found {
		out = append(out, p)
	}
	sort.Strings(out)
	var res []string
	for _, p := range out {
		if len(res) > 0 && strings.HasPrefix(p, res[len(res)-1]+"/") {
			continue
		}
		res = append(res, p)
	}
	return res
}

// onlyDefaultPage: the directory holds nothing but a distro's placeholder page.
func onlyDefaultPage(p string) bool {
	entries, err := os.ReadDir(sys.Path(p))
	if err != nil {
		return true
	}
	for _, e := range entries {
		switch {
		case e.IsDir():
			return false
		case defaultPages[e.Name()]:
		case (e.Name() == "index.html" || e.Name() == "index.htm") && placeholder(filepath.Join(p, e.Name())):
		default:
			return false
		}
	}
	return true
}
