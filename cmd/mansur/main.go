// mansur is one binary with two jobs (tech doc 4.2–4.3):
//
//	mansur check                  free read-only server audit, no signup, sends nothing without consent
//	mansur connect --token T      enroll this server (called by install.sh)
//	mansur agent                  the service (mansur-agent.service)
//	mansur backup key             print the backup encryption key (save it somewhere safe)
//	mansur db-login KEY           give the login of a database the agent cannot find one for
//	mansur uninstall              remove the agent; backups in S3 stay yours
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/Mansur-Cloud/mansur-agent/internal/agent"
	"github.com/Mansur-Cloud/mansur-agent/internal/backup"
	"github.com/Mansur-Cloud/mansur-agent/internal/check"
	"github.com/Mansur-Cloud/mansur-agent/internal/client"
	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
	"github.com/Mansur-Cloud/mansur-agent/internal/state"
	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

// Set at build time (-ldflags -X).
var (
	version    = "dev"
	defaultAPI = "https://api.mansurcloud.ru"
	botName    = "mansurcloud_bot"
)

func api() string {
	if v := os.Getenv("MANSUR_API"); v != "" {
		return v
	}
	return defaultAPI
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "check":
		err = runCheck(ctx, os.Args[2:])
	case "connect":
		err = runConnect(ctx, os.Args[2:])
	case "agent":
		err = runAgent(ctx)
	case "backup":
		err = runBackupCmd(os.Args[2:])
	case "db-login":
		err = runDBLogin(ctx, os.Args[2:])
	case "uninstall":
		err = runUninstall(ctx)
	case "version", "--version", "-v":
		fmt.Println(version)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `Использование:
  mansur check [--share] [--json] [--yes|--no]   проверить сервер (только чтение)
  mansur connect --token T [--observe]           подключить сервер к Mansur
  mansur agent                                   запустить агента (systemd)
  mansur backup key                              показать ключ шифрования бэкапов
  mansur backup restic <команда restic>          restic с ключами агента (восстановление вручную)
  mansur db-login <контейнер|тип@порт> [--remove] логин базы, если агент не нашёл его сам
  mansur uninstall                               удалить агента (бэкапы в хранилище останутся)
  mansur version`)
	os.Exit(2)
}

func isTTY(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

func runCheck(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	share := fs.Bool("share", false, "загрузить анонимный отчёт и получить ссылку")
	asJSON := fs.Bool("json", false, "вывести JSON")
	yes := fs.Bool("yes", false, "согласиться на отправку анонимной статистики")
	no := fs.Bool("no", false, "не спрашивать и ничего не отправлять")
	_ = fs.Parse(args)

	if os.Geteuid() != 0 && !*asJSON {
		fmt.Fprintln(os.Stderr, "Подсказка: с sudo проверка увидит больше (настройки SSH, журнал ядра, логи Docker).")
	}
	rep := check.Run(ctx)
	anon := check.AnonID()
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	start := "a" + anon
	if u := os.Getenv("MANSUR_UTM_SOURCE"); u != "" && len(u) <= 32 {
		start += "_" + strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
				return r
			}
			return -1
		}, u)
	}
	botURL := "https://t.me/" + botName + "?start=" + start
	check.Render(os.Stdout, rep, isTTY(os.Stdout) && os.Getenv("NO_COLOR") == "", botURL)

	if check.TelemetryDisabled() || *no {
		return nil
	}
	consent, owner := *yes || *share, ""
	if !consent {
		tty, err := os.Open("/dev/tty")
		if err != nil {
			return nil // no terminal to ask: send nothing
		}
		in := bufio.NewReader(tty) // one reader for both questions: a second one could lose typed-ahead input
		if consent = check.AskConsent(in, os.Stdout); consent {
			owner = check.AskOwner(in, os.Stdout)
		}
		tty.Close()
	}
	if !consent {
		return nil
	}
	t := check.Telemetry(rep, anon, version)
	t.Owner = owner
	if *share {
		url, err := check.Share(ctx, api(), t, rep)
		if err != nil {
			return fmt.Errorf("не удалось загрузить отчёт: %w", err)
		}
		fmt.Println("Ссылка на отчёт (без имён и путей):", url)
		return nil
	}
	if err := check.SendTelemetry(ctx, api(), t); err != nil {
		fmt.Fprintln(os.Stderr, "Статистику отправить не удалось, ничего страшного.")
	} else {
		fmt.Println("Спасибо!")
	}
	return nil
}

func runConnect(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	token := fs.String("token", "", "одноразовый токен из бота")
	mode := fs.String("mode", protocol.ModeFull, "full или observe")
	observe := fs.Bool("observe", false, "только наблюдать, ничего не менять")
	apiURL := fs.String("api", api(), "адрес API")
	_ = fs.Parse(args)
	if *token == "" {
		return fmt.Errorf("нужен --token: получите его в боте командой /connect")
	}
	if *observe {
		*mode = protocol.ModeObserve
	}
	if os.Geteuid() != 0 {
		return errors.New("нужен root: запустите через sudo")
	}
	fp := sys.Fingerprint(version)
	if cs, err := docker.List(ctx); err == nil {
		for _, c := range cs {
			if c.State == "running" {
				fp.Containers = append(fp.Containers, protocol.Container{Name: c.Name, Image: c.Image})
			}
		}
	}
	c := client.New(*apiURL, "", version)
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := c.Enroll(cctx, protocol.EnrollRequest{Token: *token, Mode: *mode, Fingerprint: fp, AnonID: check.AnonID()})
	if err != nil {
		return fmt.Errorf("регистрация не удалась: %w", err)
	}
	id := &state.Identity{API: *apiURL, ServerID: resp.ServerID, AgentKey: resp.AgentKey, CommandPublicKey: resp.CommandPublicKey}
	if *mode == protocol.ModeObserve {
		id.Overrides.ObserveOnly = true
	}
	if err := state.SaveIdentity(id); err != nil {
		return err
	}
	if err := state.SaveConfig(&resp.Config); err != nil {
		return err
	}
	_, statErr := os.Stat(filepath.Join(state.EtcDir, "restic.key"))
	hadKey := statErr == nil
	if _, err := state.ResticPassword(); err != nil {
		return err
	}
	if hadKey {
		// a reinstall: the key is kept, otherwise the existing backups could not be read
		fmt.Printf("Сервер подключён (id %d). Ключ шифрования бэкапов прежний, старые бэкапы читаются: sudo mansur backup key\n", resp.ServerID)
	} else {
		fmt.Printf("Сервер подключён (id %d). Ключ шифрования бэкапов создан на этом сервере: sudo mansur backup key\n", resp.ServerID)
	}
	return nil
}

func runAgent(ctx context.Context) error {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	id, err := state.LoadIdentity()
	if err != nil {
		return fmt.Errorf("агент не подключён: %w", err)
	}
	a, err := agent.New(version, id)
	if err != nil {
		return err
	}
	return a.Run(ctx)
}

func runBackupCmd(args []string) error {
	if len(args) == 1 && args[0] == "key" {
		key, err := state.ResticPassword()
		if err != nil {
			return err
		}
		fmt.Println("Ключ шифрования бэкапов (restic). Сохраните его в менеджер паролей:")
		fmt.Println(key)
		fmt.Println("Без этого ключа бэкапы не расшифровать, даже нам.")
		return nil
	}
	if len(args) >= 1 && args[0] == "restic" {
		// manual restore without the bot: docs/restore.md
		if os.Geteuid() != 0 {
			return errors.New("нужен root: sudo mansur backup restic …")
		}
		cfg, err := state.LoadConfig()
		if err != nil || cfg.Backup.Repository == "" {
			return errors.New("бэкап ещё не настроен: подтвердите план в боте")
		}
		if len(args) == 1 {
			fmt.Println("Запускает restic с хранилищем и ключами этого сервера. Примеры:\n" +
				"  sudo mansur backup restic snapshots\n" +
				"  sudo mansur backup restic restore latest --target /root/restore --include /var/www/site\n" +
				"Пошагово: https://github.com/Mansur-Cloud/mansur-agent/blob/main/docs/restore.md")
			return nil
		}
		r, err := backup.NewRestic(cfg.Backup)
		if err != nil {
			return err
		}
		return r.Interactive(context.Background(), args[1:]...)
	}
	return fmt.Errorf("использование:\n  mansur backup key                 показать ключ шифрования\n  mansur backup restic snapshots    список копий\n  mansur backup restic restore latest --target /root/restore --include /var/www/site\nПодробно: https://github.com/Mansur-Cloud/mansur-agent/blob/main/docs/restore.md")
}

func runUninstall(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("нужен root: sudo mansur uninstall")
	}
	fmt.Println("Удаляю агента. Бэкапы в хранилище остаются вашими; ключ шифрования остаётся в /etc/mansur/restic.key.")
	if id, err := state.LoadIdentity(); err == nil {
		reportUninstall(ctx, client.New(id.API, id.AgentKey, version), os.Stdout)
	}
	return agent.Uninstall(ctx)
}

// reportUninstall tells Mansur Cloud before the files go: otherwise the server stays in the
// list, takes the plan slot and raises "server unreachable" in five minutes.
// A failure does not stop the uninstall: the owner can still disconnect the server in the bot.
func reportUninstall(ctx context.Context, c *client.Client, out io.Writer) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	err := c.Uninstalled(ctx)
	var he *client.HTTPError
	switch {
	case err == nil:
		fmt.Fprintln(out, "Mansur Cloud знает об удалении: сервер убран из списка.")
	case errors.As(err, &he) && he.Code == http.StatusUnauthorized:
		// the key is already revoked: the server was disconnected from the bot
	default:
		fmt.Fprintf(out, "Не удалось сообщить Mansur Cloud об удалении (%v).\n"+
			"Отключите сервер в боте: /status → «Отключить сервер», иначе придёт тревога «сервер недоступен».\n", err)
	}
}

// runDBLogin stores the login of a database in a container for the agent to use when the
// password is not in the container's environment. It stays on this server (ADR-019).
func runDBLogin(ctx context.Context, args []string) error {
	if len(args) == 0 || len(args) > 2 || (len(args) == 2 && args[1] != "--remove") {
		return errors.New("использование: sudo mansur db-login <контейнер или тип@порт> [--remove]")
	}
	if os.Geteuid() != 0 {
		return errors.New("нужен root: sudo mansur db-login " + args[0])
	}
	name := args[0]
	if len(args) == 2 {
		if err := state.SaveDBLogin(name, "", ""); err != nil {
			return err
		}
		fmt.Printf("Логин для %s удалён, агент снова ищет его сам.\n", name)
		return nil
	}
	keys := backup.LoginKeys(ctx)
	if !slices.Contains(keys, name) {
		return fmt.Errorf("не нашли запущенную базу %s. Сейчас на сервере: %s", name, strings.Join(keys, ", "))
	}
	in := bufio.NewReader(os.Stdin)
	fmt.Print("Пользователь базы (для Redis без ACL нажмите Enter): ")
	user, _ := in.ReadString('\n')
	user = strings.TrimSpace(user)
	fmt.Print("Пароль: ")
	var pass string
	if isTTY(os.Stdin) {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			return err
		}
		pass = string(b)
	} else {
		pass, _ = in.ReadString('\n')
		pass = strings.TrimRight(pass, "\r\n")
	}
	if user == "" && pass == "" {
		return errors.New("ничего не ввели, логин не сохранён")
	}
	if err := state.SaveDBLogin(name, user, pass); err != nil {
		return err
	}
	fmt.Printf("Сохранено в %s/db/%s (только для root, никуда не отправляется). Проверяю…\n", state.EtcDir, name)
	kinds, err := backup.CheckLogin(ctx, name)
	if err != nil {
		return fmt.Errorf("с этим логином не вышло, он остался сохранён — исправьте и запустите снова: %w", err)
	}
	fmt.Printf("Подключились (%s). Следующий бэкап возьмёт этот логин.\n", strings.Join(kinds, ", "))
	return nil
}
