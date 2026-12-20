package backup

// Things of the host itself that are not databases: hosting panels, and the small helpers
// for versions. Databases on the host are found and dumped like any other (instance.go,
// dbexec.go): by their process, with the access the system already set up for local
// administration (peer for Postgres, /root/.my.cnf or the socket for MySQL, the Redis
// config), or a login given with `mansur db-login`.

import (
	"bufio"
	"fmt"
	"strings"

	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
)

// Panels keep their own layout and their own backup tooling; we say so instead of guessing.
var panels = []struct{ path, name string }{
	{"/usr/local/mgr5", "ISPmanager"},
	{"/usr/local/fastpanel2", "FastPanel"},
	{"/www/server/panel", "aaPanel"},
	{"/usr/local/hestia", "HestiaCP"},
	{"/usr/local/vesta", "VestaCP"},
	{"/usr/local/cpanel", "cPanel"},
	{"/usr/local/psa", "Plesk"},
	{"/usr/local/CyberCP", "CyberPanel"},
}

func panelNotes() []string {
	var notes []string
	for _, p := range panels {
		if sys.Exists(p.path) {
			notes = append(notes, fmt.Sprintf("Панель %s: её сайты и почту лучше бэкапить и её средствами тоже. Базы на этом сервере я сохраняю, папки сайтов добавьте кнопкой «Добавить папку».", p.name))
		}
	}
	return notes
}

func firstField(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return s
}

// major: "16.4" -> "16", "10.11.6-MariaDB" -> "10" (the caller adds minor where needed).
func major(v string) string {
	v, _, _ = strings.Cut(v, ".")
	return v
}

func majorMinor(v string) string {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return v
	}
	return parts[0] + "." + parts[1]
}

func mysqlImage(ver string) string {
	if strings.Contains(strings.ToLower(ver), "mariadb") {
		return "mariadb:" + majorMinor(ver)
	}
	return "mysql:" + majorMinor(ver)
}

func lastLine(s string) string {
	var last string
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		if t := strings.TrimSpace(sc.Text()); t != "" {
			last = t
		}
	}
	return last
}
