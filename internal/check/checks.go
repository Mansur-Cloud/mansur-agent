// Package check implements `mansur check`: a read-only server audit that takes
// 10–30 seconds and changes nothing (tech doc 4.2).
package check

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

// DocsBase is where "how to fix" articles live; set at build time.
var DocsBase = "https://mansurcloud.ru/docs/"

// Env is what checks share: collected once per run.
type Env struct {
	Ctx        context.Context
	Containers []docker.Container
	HasDocker  bool
	Now        time.Time
}

// Check is one item of the audit. Group and Title describe what is checked for the shared
// report; OK is the public note when nothing is found. Applies (optional) says whether the
// check makes sense on this server and, when it does not, why (shown as "skip").
type Check struct {
	ID      string
	Group   string
	Title   string
	OK      string
	Applies func(e *Env) (bool, string)
	Run     func(e *Env) []protocol.Finding
}

// withFacts adds public facts (protocol.Finding.Facts) to a finding.
func withFacts(fd protocol.Finding, facts ...string) protocol.Finding {
	fd.Facts = append(fd.Facts, facts...)
	return fd
}

// f builds a finding. autofix is true only when the installed agent really closes the problem
// itself (backups with restore checks, the security baseline from the bot, restarts of crashed
// containers): check prints "Mansur закроет сам N", so a promise here must hold (TestAutoFixable).
// Every id needs a page at DocsBase+id: deploy/landing/docs/<id>/ in mansur-server (TestDocIDs).
func f(id, group, sev, title, detail string, autofix bool) protocol.Finding {
	return protocol.Finding{ID: id, Group: group, Severity: sev, Title: title, Detail: detail, FixURL: DocsBase + id, AutoFixable: autofix}
}

func needDocker(e *Env) (bool, string) { return e.HasDocker, "Docker не установлен" }

// All returns the checks in display order.
func All() []Check {
	return []Check{
		{"backup", "Бэкапы", "Автоматические бэкапы и проверка восстановления", "бэкап по расписанию есть, восстановление проверяет агент Mansur", nil, checkBackups},
		{"ssh", "Безопасность", "Вход по SSH", "пароли выключены, вход только по ключу", func(*Env) (bool, string) {
			return sys.Exists("/etc/ssh/sshd_config"), "sshd не установлен"
		}, checkSSH},
		{"ports", "Безопасность", "Порты баз данных снаружи", "PostgreSQL, MySQL, MongoDB, Redis и другие слушают только локально", nil, checkExposedPorts},
		{"env", "Безопасность", "Секреты в каталогах сайтов", ".env, ключей и .git в каталогах веб-сервера нет", nil, checkExposedSecrets},
		{"autoupdates", "Безопасность", "Автообновления безопасности", "unattended-upgrades включён", func(*Env) (bool, string) {
			_, id, _ := sys.OSRelease()
			return id == "ubuntu" || id == "debian", "проверяется только на Ubuntu и Debian"
		}, checkAutoUpdates},
		{"fail2ban", "Безопасность", "Защита от перебора паролей", "fail2ban работает", nil, checkFail2ban},
		{"firewall", "Безопасность", "Firewall", "входящие соединения фильтруются", nil, checkFirewall},
		{"restart_policy", "Надёжность", "Перезапуск контейнеров после падения", "у всех запущенных контейнеров есть restart policy", needDocker, checkRestartPolicy},
		{"containers", "Надёжность", "Состояние контейнеров", "упавших и нездоровых контейнеров нет", needDocker, checkContainers},
		{"disk", "Надёжность", "Свободное место на дисках", "все диски заполнены меньше чем на 85%", nil, checkDisk},
		{"docker_logs", "Надёжность", "Ротация логов Docker", "ротация настроена, логи не разрастаются", needDocker, checkDockerLogs},
		{"ssl", "Надёжность", "Срок SSL-сертификатов", "все сертификаты действуют больше 14 дней", func(*Env) (bool, string) {
			return len(CertFiles()) > 0, "сертификатов certbot, Caddy или nginx не нашлось"
		}, checkSSL},
		{"memory", "Ресурсы", "Память и swap", "памяти хватает или swap включён", nil, checkMemory},
		{"oom", "Ресурсы", "OOM-killer за неделю", "ядро не убивало процессы из-за нехватки памяти", nil, checkOOM},
		{"reboot", "Ресурсы", "Перезагрузка после обновлений", "перезагрузка не нужна", nil, checkReboot},
	}
}

// ---------------------------------------------------------------------------
// Backups

var backupWords = regexp.MustCompile(`(?i)(pg_dump|pg_dumpall|mysqldump|mariadb-dump|mongodump|restic|borg|rclone|duplicity|kopia|rsnapshot|backup)`)

func cronSources() []string {
	files := []string{"/etc/crontab"}
	for _, dir := range []string{"/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/var/spool/cron/crontabs", "/var/spool/cron"} {
		entries, _ := os.ReadDir(sys.Path(dir))
		for _, e := range entries {
			if !e.IsDir() {
				files = append(files, filepath.Join(dir, e.Name()))
			}
		}
	}
	return files
}

// HasScheduledBackup reports whether some cron job or systemd timer looks like a backup.
func HasScheduledBackup() (bool, string) {
	for _, file := range cronSources() {
		if base := filepath.Base(file); backupWords.MatchString(base) {
			return true, file
		}
		for _, line := range strings.Split(sys.ReadFile(file), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if backupWords.MatchString(line) {
				return true, file
			}
		}
	}
	for _, dir := range []string{"/etc/systemd/system", "/lib/systemd/system"} {
		entries, _ := os.ReadDir(sys.Path(dir))
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".timer") && backupWords.MatchString(e.Name()) && !strings.HasPrefix(e.Name(), "mansur") {
				return true, filepath.Join(dir, e.Name())
			}
		}
	}
	if sys.Exists("/etc/mansur/agent.yaml") {
		return true, "mansur"
	}
	return false, ""
}

var dumpRe = regexp.MustCompile(`(?i)\.(sql|sql\.gz|dump|bak|tar\.gz|tgz|zst|rdb|archive)$`)

// findDumps looks for recent dump files in the usual places (depth-limited).
func findDumps(now time.Time) (recent, old []string) {
	roots := []string{"/root", "/var/backups", "/backup", "/backups", "/opt", "/srv"}
	homes, _ := os.ReadDir(sys.Path("/home"))
	for _, h := range homes {
		roots = append(roots, "/home/"+h.Name())
	}
	for _, root := range roots {
		base := sys.Path(root)
		_ = filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if strings.Count(strings.TrimPrefix(p, base), "/") > 3 || d.Name() == "node_modules" || strings.HasPrefix(d.Name(), ".") && p != base {
					return filepath.SkipDir
				}
				return nil
			}
			if !dumpRe.MatchString(d.Name()) || strings.HasPrefix(p, sys.Path("/var/backups")) && strings.HasPrefix(d.Name(), "dpkg") {
				return nil
			}
			info, err := d.Info()
			if err != nil || info.Size() < 1024 {
				return nil
			}
			rel := strings.TrimPrefix(p, sys.Root)
			if now.Sub(info.ModTime()) < 7*24*time.Hour {
				recent = append(recent, rel)
			} else {
				old = append(old, rel)
			}
			return nil
		})
	}
	return
}

func checkBackups(e *Env) []protocol.Finding {
	var out []protocol.Finding
	scheduled, _ := HasScheduledBackup()
	recent, old := findDumps(e.Now)
	if !scheduled && len(recent) == 0 {
		out = append(out, withFacts(f("backup.none", "Бэкапы", protocol.SevCrit, "Нет автоматических бэкапов",
			"Не нашёл ни задания cron/systemd с бэкапом, ни свежих дампов баз. Если сервер умрёт, данные пропадут.", true),
			"заданий бэкапа в cron и systemd: 0", fmt.Sprintf("дампов баз за неделю: 0, старше недели: %d", len(old))))
	} else if !scheduled && len(old) > 0 && len(recent) == 0 {
		out = append(out, withFacts(f("backup.stale", "Бэкапы", protocol.SevCrit, "Бэкапы устарели",
			fmt.Sprintf("Найдено дампов: %d, но ни одного свежее недели.", len(old)), true),
			fmt.Sprintf("дампов старше недели: %d, свежих: 0", len(old))))
	}
	if len(recent) > 0 {
		rootDev, err1 := sys.DeviceOf(sys.Path("/"))
		same := 0
		for _, p := range recent {
			if d, err := sys.DeviceOf(sys.Path(p)); err == nil && err1 == nil && d == rootDev {
				same++
			}
		}
		if same > 0 {
			out = append(out, withFacts(f("backup.same_disk", "Бэкапы", protocol.SevWarn, "Бэкапы лежат на том же диске",
				fmt.Sprintf("%d свежих дампов на системном диске. Бэкап на том же диске умрёт вместе с сервером.", same), true),
				fmt.Sprintf("свежих дампов на системном диске: %d из %d", same, len(recent))))
		}
	}
	// Backups exist but nobody tests restores (the agent does, so skip when it is installed).
	if (scheduled || len(recent) > 0) && !sys.Exists("/etc/mansur/agent.yaml") {
		fd := f("backup.untested", "Бэкапы", protocol.SevWarn, "Восстановление из бэкапа никто не проверял",
			"Бэкап, из которого ни разу не восстанавливались, — это надежда, а не бэкап.", true)
		if scheduled {
			fd.Facts = append(fd.Facts, "бэкап по расписанию: есть")
		}
		if len(recent) > 0 {
			fd.Facts = append(fd.Facts, fmt.Sprintf("дампов баз за неделю: %d", len(recent)))
		}
		out = append(out, withFacts(fd, "автоматической проверки восстановления нет"))
	}
	return out
}

// ---------------------------------------------------------------------------
// Security

func sshConfig(ctx context.Context) map[string]string {
	cfg := map[string]string{}
	// sshd -T prints the effective config (needs root); fall back to parsing files.
	if out, err := sys.Run(ctx, 5*time.Second, "sshd", "-T"); err == nil && sys.Root == "" {
		for _, line := range strings.Split(out, "\n") {
			k, v, _ := strings.Cut(line, " ")
			cfg[strings.ToLower(k)] = strings.ToLower(strings.TrimSpace(v))
		}
		return cfg
	}
	files := []string{}
	entries, _ := os.ReadDir(sys.Path("/etc/ssh/sshd_config.d"))
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".conf") {
			files = append(files, "/etc/ssh/sshd_config.d/"+e.Name())
		}
	}
	sort.Strings(files)
	files = append(files, "/etc/ssh/sshd_config")
	// sshd uses the FIRST value found; Include of sshd_config.d comes first on Ubuntu/Debian
	for _, file := range files {
		sc := bufio.NewScanner(strings.NewReader(sys.ReadFile(file)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.HasPrefix(strings.ToLower(line), "match ") {
				break
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			k := strings.ToLower(fields[0])
			if _, ok := cfg[k]; !ok {
				cfg[k] = strings.ToLower(fields[1])
			}
		}
	}
	return cfg
}

func checkSSH(e *Env) []protocol.Finding {
	if !sys.Exists("/etc/ssh/sshd_config") {
		return nil
	}
	cfg := sshConfig(e.Ctx)
	pass := cfg["passwordauthentication"]
	if pass == "" {
		pass = "yes" // OpenSSH default
	}
	root := cfg["permitrootlogin"]
	if root == "" {
		root = "prohibit-password"
	}
	facts := []string{"PasswordAuthentication " + pass, "PermitRootLogin " + root}
	if pass == "yes" && root == "yes" {
		return []protocol.Finding{withFacts(f("ssh.root_password", "Безопасность", protocol.SevCrit, "Вход root по паролю через SSH разрешён",
			"Самая частая причина взлома VPS: боты круглосуточно перебирают пароли root. Включите вход по ключу и PasswordAuthentication no.", false), facts...)}
	}
	if pass == "yes" {
		return []protocol.Finding{withFacts(f("ssh.password_auth", "Безопасность", protocol.SevWarn, "SSH принимает пароли",
			"Вход по паролю открыт для перебора. Надёжнее только ключи.", false), facts...)}
	}
	return nil
}

var dbPorts = map[int]string{5432: "PostgreSQL", 3306: "MySQL", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 5984: "CouchDB"}

// ListeningPublic returns ports listening on all interfaces (0.0.0.0 / ::).
func ListeningPublic() map[int]bool {
	res := map[int]bool{}
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		lines := strings.Split(sys.ReadFile(file), "\n")
		for _, line := range lines[1:] {
			fields := strings.Fields(line)
			if len(fields) < 4 || fields[3] != "0A" { // 0A = LISTEN
				continue
			}
			addr, portHex, ok := strings.Cut(fields[1], ":")
			if !ok {
				continue
			}
			if strings.Trim(addr, "0") != "" { // not 0.0.0.0 / ::
				continue
			}
			port, err := strconv.ParseInt(portHex, 16, 32)
			if err == nil {
				res[int(port)] = true
			}
		}
	}
	return res
}

func checkExposedPorts(e *Env) []protocol.Finding {
	exposed := map[string]bool{}
	public := map[string]bool{} // same without container names
	pub := ListeningPublic()
	for port, name := range dbPorts {
		if pub[port] {
			exposed[fmt.Sprintf("%s (%d)", name, port)] = true
			public[fmt.Sprintf("%s :%d на 0.0.0.0", name, port)] = true
		}
	}
	// Docker publishes ports through iptables, bypassing ufw: the classic vibe-coder mistake.
	for _, c := range e.Containers {
		for _, p := range c.Ports {
			port, _ := strconv.Atoi(p.HostPort)
			if name, ok := dbPorts[port]; ok && (p.HostIP == "" || p.HostIP == "0.0.0.0" || p.HostIP == "::") {
				exposed[fmt.Sprintf("%s (%d, контейнер %s)", name, port, c.Name)] = true
				public[fmt.Sprintf("%s :%d опубликован из Docker", name, port)] = true
			}
		}
	}
	if len(exposed) == 0 {
		return nil
	}
	list := keys(exposed)
	return []protocol.Finding{withFacts(f("net.db_exposed", "Безопасность", protocol.SevCrit, "База данных открыта в интернет",
		"Слушают на всех адресах: "+strings.Join(list, ", ")+". Docker публикует порты в обход ufw: привяжите их к 127.0.0.1 в docker-compose.", false),
		keys(public)...)}
}

func webRoots() []string {
	roots := map[string]bool{"/var/www": true, "/usr/share/nginx/html": true, "/srv/www": true}
	re := regexp.MustCompile(`(?m)(?:^|[{;]|\s)root\s+([^;\s]+)\s*;`)
	for _, dir := range []string{"/etc/nginx/sites-enabled", "/etc/nginx/conf.d"} {
		entries, _ := os.ReadDir(sys.Path(dir))
		for _, e := range entries {
			for _, m := range re.FindAllStringSubmatch(sys.ReadFile(filepath.Join(dir, e.Name())), -1) {
				roots[strings.TrimSpace(m[1])] = true
			}
		}
	}
	return keys(roots)
}

func checkExposedSecrets(e *Env) []protocol.Finding {
	var found []string
	for _, root := range webRoots() {
		base := sys.Path(root)
		_ = filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if d.Name() == "node_modules" || strings.Count(strings.TrimPrefix(p, base), "/") > 4 {
					return filepath.SkipDir
				}
				if d.Name() == ".git" {
					found = append(found, strings.TrimPrefix(p, sys.Root))
					return filepath.SkipDir
				}
				return nil
			}
			n := d.Name()
			if n == ".env" || strings.HasPrefix(n, ".env.") && n != ".env.example" || strings.HasSuffix(n, ".pem") || n == "id_rsa" {
				found = append(found, strings.TrimPrefix(p, sys.Root))
			}
			if len(found) > 20 {
				return filepath.SkipAll
			}
			return nil
		})
	}
	if len(found) == 0 {
		return nil
	}
	kinds := map[string]bool{}
	for _, p := range found {
		switch n := filepath.Base(p); {
		case n == ".git":
			kinds[".git"] = true
		case strings.HasPrefix(n, ".env"):
			kinds[".env"] = true
		default:
			kinds["ключи (.pem, id_rsa)"] = true
		}
	}
	n := fmt.Sprintf("найдено: %d", len(found))
	if len(found) > 20 {
		n = "найдено: больше 20"
	}
	return []protocol.Finding{withFacts(f("web.secrets_exposed", "Безопасность", protocol.SevCrit, "Секреты в публичном каталоге веб-сервера",
		"Файлы .env, ключи или .git внутри каталога сайта могут скачать все: "+strings.Join(first(found, 5), ", "), false),
		n, "что: "+strings.Join(keys(kinds), ", "))}
}

func checkAutoUpdates(e *Env) []protocol.Finding {
	_, id, _ := sys.OSRelease()
	if id != "ubuntu" && id != "debian" {
		return nil
	}
	conf := sys.ReadFile("/etc/apt/apt.conf.d/20auto-upgrades") + sys.ReadFile("/etc/apt/apt.conf.d/10periodic")
	if strings.Contains(conf, `Unattended-Upgrade "1"`) && sys.Exists("/usr/bin/unattended-upgrade") {
		return nil
	}
	facts := []string{"APT::Periodic::Unattended-Upgrade не равен 1"}
	if !sys.Exists("/usr/bin/unattended-upgrade") {
		facts = []string{"пакет unattended-upgrades не установлен"}
	}
	return []protocol.Finding{withFacts(f("sec.autoupdates", "Безопасность", protocol.SevWarn, "Автообновления безопасности выключены",
		"Уязвимости в системе не закрываются сами. Включаются пакетом unattended-upgrades.", true), facts...)}
}

func checkFail2ban(e *Env) []protocol.Finding {
	if out, _ := sys.Run(e.Ctx, 5*time.Second, "systemctl", "is-active", "fail2ban"); out == "active" {
		return nil
	}
	if sys.Exists("/etc/systemd/system/multi-user.target.wants/fail2ban.service") {
		return nil
	}
	fact := "fail2ban не установлен"
	if sys.Exists("/usr/bin/fail2ban-server") {
		fact = "fail2ban установлен, но не запущен"
	}
	return []protocol.Finding{withFacts(f("sec.fail2ban", "Безопасность", protocol.SevWarn, "Нет защиты от перебора паролей (fail2ban)",
		"fail2ban блокирует IP, которые перебирают пароли SSH.", true), fact)}
}

func checkFirewall(e *Env) []protocol.Finding {
	if out, err := sys.Run(e.Ctx, 5*time.Second, "ufw", "status"); err == nil && strings.Contains(out, "Status: active") {
		return nil
	}
	if out, err := sys.Run(e.Ctx, 5*time.Second, "nft", "list", "ruleset"); err == nil && strings.Contains(out, "hook input") && strings.Contains(out, "drop") {
		return nil
	}
	if out, err := sys.Run(e.Ctx, 5*time.Second, "iptables", "-S", "INPUT"); err == nil && strings.Contains(out, "-P INPUT DROP") {
		return nil
	}
	return []protocol.Finding{withFacts(f("sec.firewall", "Безопасность", protocol.SevWarn, "Firewall не включён",
		"Любой сервис, который случайно слушает наружу, доступен из интернета.", true),
		"ufw не активен", "в nftables и iptables нет политики drop для входящих")}
}

// ---------------------------------------------------------------------------
// Reliability

func checkRestartPolicy(e *Env) []protocol.Finding {
	var names []string
	running := 0
	for _, c := range e.Containers {
		if c.State == "running" {
			running++
		}
		if c.State == "running" && (c.RestartPolicy == "" || c.RestartPolicy == "no") {
			names = append(names, c.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	return []protocol.Finding{withFacts(f("docker.restart_policy", "Надёжность", protocol.SevWarn, "Контейнеры не поднимутся сами после падения",
		"Без restart policy: "+strings.Join(first(names, 8), ", ")+". Добавьте restart: unless-stopped.", true),
		fmt.Sprintf("без restart policy: %d из %d запущенных", len(names), running))}
}

func checkContainers(e *Env) []protocol.Finding {
	var bad []string
	var unhealthy, restarting, exited int
	for _, c := range e.Containers {
		switch {
		case c.Health == "unhealthy":
			unhealthy++
		case c.State == "restarting":
			restarting++
		case c.State == "exited" && c.ExitCode != 0 && c.RestartPolicy != "no" && c.RestartPolicy != "":
			exited++
		default:
			continue
		}
		bad = append(bad, c.Name)
	}
	if len(bad) == 0 {
		return nil
	}
	var facts []string
	for _, x := range []struct {
		n    int
		what string
	}{{unhealthy, "health: unhealthy"}, {restarting, "перезапускаются по кругу"}, {exited, "упали с ненулевым кодом"}} {
		if x.n > 0 {
			facts = append(facts, fmt.Sprintf("%s: %d", x.what, x.n))
		}
	}
	return []protocol.Finding{withFacts(f("docker.unhealthy", "Надёжность", protocol.SevWarn, "Есть упавшие или нездоровые контейнеры",
		strings.Join(first(bad, 8), ", "), true), append(facts, fmt.Sprintf("всего контейнеров: %d", len(e.Containers)))...)}
}

func checkDisk(e *Env) []protocol.Finding {
	var out []protocol.Finding
	for _, m := range sys.Mounts() {
		d, err := sys.Disk(m)
		if err != nil || d.TotalBytes == 0 {
			continue
		}
		fact := fmt.Sprintf("занято %.0f%%: свободно %.1f из %.1f ГБ", d.UsedPct, float64(d.FreeBytes)/(1<<30), float64(d.TotalBytes)/(1<<30))
		switch {
		case d.UsedPct >= 95:
			out = append(out, withFacts(f("disk.full", "Надёжность", protocol.SevCrit, fmt.Sprintf("Диск %s заполнен на %.0f%%", m, d.UsedPct),
				"Когда место кончится, база и приложение начнут падать.", false), fact))
		case d.UsedPct >= 85:
			out = append(out, withFacts(f("disk.high", "Надёжность", protocol.SevWarn, fmt.Sprintf("Диск %s заполнен на %.0f%%", m, d.UsedPct),
				"Частая причина ночных падений.", false), fact))
		}
	}
	return out
}

func checkDockerLogs(e *Env) []protocol.Finding {
	if !e.HasDocker {
		return nil
	}
	var big int64
	var bigName string
	matches, _ := filepath.Glob(sys.Path("/var/lib/docker/containers/*/*-json.log"))
	for _, p := range matches {
		if st, err := os.Stat(p); err == nil && st.Size() > big {
			big, bigName = st.Size(), p
		}
	}
	var daemon struct {
		LogDriver string            `json:"log-driver"`
		LogOpts   map[string]string `json:"log-opts"`
	}
	_ = json.Unmarshal([]byte(sys.ReadFile("/etc/docker/daemon.json")), &daemon)
	rotated := daemon.LogDriver == "local" || daemon.LogDriver == "journald" || daemon.LogOpts["max-size"] != ""
	driver := daemon.LogDriver
	if driver == "" {
		driver = "json-file"
	}
	facts := []string{"log-driver " + driver}
	if daemon.LogOpts["max-size"] == "" {
		facts = append(facts, "max-size не задан")
	}
	if big > 0 {
		facts = append(facts, fmt.Sprintf("самый большой лог: %.1f МБ", float64(big)/(1<<20)))
	}
	if big > 1<<30 {
		_ = bigName
		return []protocol.Finding{withFacts(f("docker.logs_huge", "Надёжность", protocol.SevCrit, "Логи Docker занимают гигабайты",
			fmt.Sprintf("Самый большой лог контейнера: %.1f ГБ. Без ротации он заполнит диск.", float64(big)/(1<<30)), false), facts...)}
	}
	if !rotated {
		return []protocol.Finding{withFacts(f("docker.logs_rotation", "Надёжность", protocol.SevWarn, "У логов Docker нет ротации",
			"По умолчанию логи контейнеров растут бесконечно. Нужен log-opts max-size в /etc/docker/daemon.json.", false), facts...)}
	}
	return nil
}

// CertFiles finds TLS certificates of certbot and Caddy on the host.
func CertFiles() []string {
	var files []string
	m1, _ := filepath.Glob(sys.Path("/etc/letsencrypt/live/*/cert.pem"))
	files = append(files, m1...)
	// certificates nginx is configured with directly (bought, self-signed, other ACME
	// clients); certbot's are covered above, the distro's snakeoil is not a site's
	re := regexp.MustCompile(`(?m)(?:^|[{;]|\s)ssl_certificate\s+([^;\s]+)\s*;`)
	seen := map[string]bool{}
	for _, dir := range []string{"/etc/nginx/sites-enabled", "/etc/nginx/conf.d"} {
		entries, _ := os.ReadDir(sys.Path(dir))
		for _, e := range entries {
			for _, m := range re.FindAllStringSubmatch(sys.ReadFile(filepath.Join(dir, e.Name())), -1) {
				p := strings.Trim(m[1], `"'`)
				if seen[p] || strings.Contains(p, "$") || strings.Contains(p, "snakeoil") || strings.HasPrefix(p, "/etc/letsencrypt/") {
					continue
				}
				seen[p] = true
				if _, err := os.Stat(sys.Path(p)); err == nil {
					files = append(files, sys.Path(p))
				}
			}
		}
	}
	for _, root := range []string{"/var/lib/caddy/.local/share/caddy/certificates", "/root/.local/share/caddy/certificates"} {
		_ = filepath.WalkDir(sys.Path(root), func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasSuffix(p, ".crt") {
				files = append(files, p)
			}
			return nil
		})
	}
	return files
}

// CertExpiry parses a PEM certificate and returns (CN or first DNS name, NotAfter).
func CertExpiry(path string) (string, time.Time, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", time.Time{}, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return "", time.Time{}, fmt.Errorf("no PEM in %s", path)
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", time.Time{}, err
	}
	name := c.Subject.CommonName
	if len(c.DNSNames) > 0 {
		name = c.DNSNames[0]
	}
	return name, c.NotAfter, nil
}

func checkSSL(e *Env) []protocol.Finding {
	var out []protocol.Finding
	for _, p := range CertFiles() {
		name, until, err := CertExpiry(p)
		if err != nil {
			continue
		}
		left := until.Sub(e.Now)
		switch {
		case left < 0:
			out = append(out, withFacts(f("ssl.expired", "Надёжность", protocol.SevCrit, "SSL-сертификат истёк",
				name+": браузеры показывают ошибку вместо сайта.", false), fmt.Sprintf("истёк %d дн. назад", int(-left.Hours()/24))))
		case left < 14*24*time.Hour:
			days := int(left.Hours() / 24)
			out = append(out, withFacts(f("ssl.expiring", "Надёжность", protocol.SevWarn, fmt.Sprintf("SSL-сертификат истекает через %d дн.", days),
				name+": автопродление, похоже, не работает. Обычно сертификат обновляется за 30 дней.", false), fmt.Sprintf("осталось %d дн.", days)))
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Resources

func checkMemory(e *Env) []protocol.Finding {
	mi := sys.MemInfo()
	if mi["MemTotal"] == 0 {
		return nil
	}
	if mi["SwapTotal"] == 0 && mi["MemTotal"] < 3*1024*1024 {
		return []protocol.Finding{withFacts(f("mem.no_swap", "Ресурсы", protocol.SevWarn, "Нет swap при маленьком объёме памяти",
			fmt.Sprintf("RAM %d МБ и нет swap: при всплеске нагрузки ядро убьёт процесс (OOM).", mi["MemTotal"]/1024), false),
			fmt.Sprintf("RAM %d МБ, доступно %d МБ", mi["MemTotal"]/1024, mi["MemAvailable"]/1024), "swap 0 МБ")}
	}
	return nil
}

var oomRe = regexp.MustCompile(`(?i)(out of memory: killed process|oom-kill|oom_reaper)`)

func checkOOM(e *Env) []protocol.Finding {
	out, err := sys.Run(e.Ctx, 15*time.Second, "journalctl", "-k", "--since", "7 days ago", "--no-pager", "-q", "-g", "Out of memory|oom-kill")
	if err != nil || out == "" {
		out, _ = sys.Run(e.Ctx, 5*time.Second, "dmesg")
	}
	n := len(oomRe.FindAllString(out, -1))
	if n == 0 {
		return nil
	}
	mi := sys.MemInfo()
	return []protocol.Finding{withFacts(f("mem.oom", "Ресурсы", protocol.SevWarn, fmt.Sprintf("Ядро убивало процессы из-за нехватки памяти (%d раз за неделю)", n),
		"Так «бот падает без объяснения». Нужен swap или больше RAM.", false),
		fmt.Sprintf("OOM-kill в журнале ядра за 7 дней: %d", n), fmt.Sprintf("RAM %d МБ, swap %d МБ", mi["MemTotal"]/1024, mi["SwapTotal"]/1024))}
}

func checkReboot(e *Env) []protocol.Finding {
	if sys.Exists("/var/run/reboot-required") {
		fd := f("sys.reboot_required", "Ресурсы", protocol.SevInfo, "Нужна перезагрузка после обновления ядра",
			"Обновления безопасности ядра применятся только после перезагрузки.", false)
		fd.Facts = []string{"есть /var/run/reboot-required", "работает ядро " + strings.TrimSpace(sys.ReadFile("/proc/sys/kernel/osrelease"))}
		if pk := strings.Fields(sys.ReadFile("/var/run/reboot-required.pkgs")); len(pk) > 0 {
			fd.Facts = append(fd.Facts, "ждут перезагрузки: "+strings.Join(first(pk, 4), ", "))
		}
		return []protocol.Finding{fd}
	}
	return nil
}

// ---------------------------------------------------------------------------

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func first(s []string, n int) []string {
	if len(s) > n {
		return append(s[:n:n], fmt.Sprintf("и ещё %d", len(s)-n))
	}
	return s
}

// AnonID returns a stable random id for this machine's check runs (no hardware data).
func AnonID() string {
	if v := os.Getenv("MANSUR_ANON_ID"); regexp.MustCompile(`^[a-f0-9]{8,32}$`).MatchString(v) {
		return v
	}
	for _, p := range []string{"/var/lib/mansur/anon_id", filepath.Join(os.Getenv("HOME"), ".config/mansur/anon_id")} {
		if b, err := os.ReadFile(p); err == nil && len(strings.TrimSpace(string(b))) == 16 {
			return strings.TrimSpace(string(b))
		}
	}
	b := make([]byte, 8)
	_, _ = randRead(b)
	id := hex.EncodeToString(b)
	for _, p := range []string{"/var/lib/mansur/anon_id", filepath.Join(os.Getenv("HOME"), ".config/mansur/anon_id")} {
		if os.MkdirAll(filepath.Dir(p), 0o700) == nil && os.WriteFile(p, []byte(id), 0o600) == nil {
			break
		}
	}
	return id
}
