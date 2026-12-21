package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/audit"
	"github.com/Mansur-Cloud/mansur-agent/internal/backup"
	"github.com/Mansur-Cloud/mansur-agent/internal/check"
	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

// ReleasePublicKey verifies agent.update binaries (base64 ed25519), set at build time.
// It is separate from the command key: compromising the API does not let anyone ship a binary.
var ReleasePublicKey = ""

// mutating commands are refused in observe mode ("только проверка").
var mutating = map[string]bool{
	protocol.CmdBackupRun: true, protocol.CmdBackupRestore: true, protocol.CmdBackupVerify: true,
	protocol.CmdServiceRestart: true, protocol.CmdBaselineApply: true,
}

// Verify checks the signature, the target server, expiry and replay.
func (a *Agent) Verify(c protocol.Command) error {
	if !protocol.AllowedCommands[c.Kind] {
		return fmt.Errorf("command %q is not in the allowed list", c.Kind)
	}
	sig, err := base64.StdEncoding.DecodeString(c.Signature)
	if err != nil || !ed25519.Verify(a.pub, protocol.SigningPayload(c), sig) {
		return errors.New("invalid signature")
	}
	if c.ServerID != a.ID.ServerID {
		return errors.New("command is for another server")
	}
	if time.Now().After(c.ExpiresAt) {
		return errors.New("command expired")
	}
	for _, id := range a.getLocal().SeenCommands {
		if id == c.ID {
			return errors.New("command replayed")
		}
	}
	return nil
}

func (a *Agent) execute(ctx context.Context, c protocol.Command) protocol.CommandResult {
	entry := audit.Entry{CommandID: c.ID, Kind: c.Kind, Args: redactArgs(c), Signature: c.Signature}
	if err := a.Verify(c); err != nil {
		entry.Outcome, entry.Error = "rejected", err.Error()
		audit.Write(entry)
		return protocol.CommandResult{Error: "rejected: " + err.Error()}
	}
	entry.Verified = true
	a.saveLocal(func(s *localState) {
		s.SeenCommands = append(s.SeenCommands, c.ID)
		if len(s.SeenCommands) > 500 {
			s.SeenCommands = s.SeenCommands[len(s.SeenCommands)-500:]
		}
	})
	if a.Config().Mode == protocol.ModeObserve && mutating[c.Kind] {
		entry.Outcome, entry.Error = "rejected", "observe mode"
		audit.Write(entry)
		return protocol.CommandResult{Error: "сервер в режиме «только проверка»: команда не выполнена"}
	}
	entry.Outcome = "started"
	audit.Write(entry)

	res := a.run(ctx, c)
	entry.TS = time.Time{}
	entry.Outcome = "ok"
	if !res.OK {
		entry.Outcome, entry.Error = "failed", res.Error
	}
	audit.Write(entry)
	return res
}

// redactArgs: config.apply carries S3 credentials; never write them to the audit log.
func redactArgs(c protocol.Command) json.RawMessage {
	if c.Kind == protocol.CmdConfigApply {
		return json.RawMessage(`{"redacted":"config"}`)
	}
	return c.Args
}

func ok(out string) protocol.CommandResult { return protocol.CommandResult{OK: true, Output: out} }
func fail(err error) protocol.CommandResult {
	return protocol.CommandResult{Error: err.Error()}
}

// reported marks a result whose outcome an event already carried (backup.finished,
// restore_test.finished): the owner gets one message, not two.
func reported(r protocol.CommandResult) protocol.CommandResult {
	r.Reported = true
	return r
}

var (
	unitRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9@._-]*\.service$`)
	// units whose start reboots, stops or suspends the machine: the agent never does that
	powerUnitRe = regexp.MustCompile(`^(systemd-(reboot|soft-reboot|poweroff|halt|kexec|suspend|hibernate|hybrid-sleep|suspend-then-hibernate)|emergency|rescue|initrd-.*)\.service$`)
)

func restartableUnit(u string) bool { return unitRe.MatchString(u) && !powerUnitRe.MatchString(u) }

func (a *Agent) run(ctx context.Context, c protocol.Command) protocol.CommandResult {
	switch c.Kind {
	case protocol.CmdConfigApply:
		var cfg protocol.AgentConfig
		if err := json.Unmarshal(c.Args, &cfg); err != nil {
			return fail(err)
		}
		a.applyServerConfig(cfg)
		return ok("config " + cfg.Version)

	case protocol.CmdBackupRun:
		var args struct{ Trigger string }
		_ = json.Unmarshal(c.Args, &args)
		if args.Trigger == "" {
			args.Trigger = "command"
		}
		if b := a.Config().Backup; !b.Confirmed || b.Repository == "" {
			return fail(errors.New("план бэкапа ещё не подтверждён"))
		}
		res := a.runBackup(ctx, args.Trigger)
		if !res.OK {
			return reported(fail(errors.New(res.Error)))
		}
		return ok("snapshot " + res.SnapshotID)

	case protocol.CmdBackupVerify:
		a.opMu.Lock()
		defer a.opMu.Unlock()
		rt := a.restoreTestLocked(ctx, a.Config())
		if !rt.OK {
			return reported(fail(errors.New(rt.Error)))
		}
		return ok(fmt.Sprintf("tables %d, rows %d", rt.TablesChecked, rt.RowsChecked))

	case protocol.CmdBackupRestore:
		var args protocol.RestoreArgs
		if err := json.Unmarshal(c.Args, &args); err != nil {
			return fail(err)
		}
		a.opMu.Lock()
		defer a.opMu.Unlock()
		target, err := backup.Restore(ctx, a.Config().Backup, args)
		if err != nil {
			return fail(err)
		}
		return ok(target)

	case protocol.CmdBackupSnaps:
		r, err := backup.NewRestic(a.Config().Backup)
		if err != nil {
			return fail(err)
		}
		snaps, err := r.Snapshots(ctx)
		if err != nil {
			return fail(err)
		}
		data, _ := json.Marshal(snaps)
		return protocol.CommandResult{OK: true, Data: data}

	case protocol.CmdServiceRestart:
		var args protocol.ServiceRestartArgs
		if err := json.Unmarshal(c.Args, &args); err != nil {
			return fail(err)
		}
		switch {
		case args.Container != "":
			list, err := docker.List(ctx)
			if err != nil {
				return fail(err)
			}
			found := false
			for _, ct := range list {
				found = found || ct.Name == args.Container
			}
			if !found {
				return fail(fmt.Errorf("контейнер %s не найден", args.Container))
			}
			if err := docker.Restart(ctx, args.Container); err != nil {
				return fail(err)
			}
			return ok("контейнер " + args.Container + " перезапущен")
		case restartableUnit(args.Unit):
			if _, err := sys.Run(ctx, 2*time.Minute, "systemctl", "restart", args.Unit); err != nil {
				return fail(err)
			}
			return ok("служба " + args.Unit + " перезапущена")
		}
		return fail(errors.New("container or unit is required"))

	case protocol.CmdBaselineApply:
		var args protocol.BaselineArgs
		if err := json.Unmarshal(c.Args, &args); err != nil {
			return fail(err)
		}
		out, err := applyBaseline(ctx, args.Item)
		if err != nil {
			return fail(err)
		}
		return ok(out)

	case protocol.CmdAgentUpdate:
		var args protocol.UpdateArgs
		if err := json.Unmarshal(c.Args, &args); err != nil {
			return fail(err)
		}
		if b := a.Config().Backup; b.Confirmed && b.BeforeUpdate {
			a.runBackup(ctx, "pre_update") // paid tariffs: backup before every agent update (tech doc 5.4)
		}
		if err := selfUpdate(ctx, args); err != nil {
			return fail(err)
		}
		go func() { time.Sleep(3 * time.Second); os.Exit(0) }() // systemd restarts us with the new binary
		return ok("updated to " + args.Version)

	case protocol.CmdAgentUninstall:
		bg := context.WithoutCancel(ctx) // must outlive the command handler
		go func() {
			time.Sleep(3 * time.Second) // let the result reach the server first
			_ = Uninstall(bg)
		}()
		return ok("uninstalling")
	}
	return fail(fmt.Errorf("unknown command %s", c.Kind))
}

// ---------------------------------------------------------------------------
// Security baseline: only after the user pressed the button in the bot (tech doc 4.3).

func aptInstall(ctx context.Context, pkg string) error {
	_, err := sys.Run(ctx, 10*time.Minute, "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "-q", pkg)
	if err != nil {
		if _, err2 := sys.Run(ctx, 5*time.Minute, "apt-get", "update", "-q"); err2 == nil {
			_, err = sys.Run(ctx, 10*time.Minute, "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "-q", pkg)
		}
	}
	return err
}

func sshPort() string {
	for _, line := range strings.Split(sys.ReadFile("/etc/ssh/sshd_config"), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.EqualFold(f[0], "Port") {
			return f[1]
		}
	}
	return "22"
}

func applyBaseline(ctx context.Context, item string) (string, error) {
	switch item {
	case "ufw":
		if err := aptInstall(ctx, "ufw"); err != nil {
			return "", err
		}
		// Never lock the user out: allow SSH and everything that listens publicly right now.
		allowed := []string{sshPort() + "/tcp"}
		for port := range check.ListeningPublic() {
			p := fmt.Sprint(port)
			if p != sshPort() {
				allowed = append(allowed, p+"/tcp")
			}
		}
		for _, p := range allowed {
			if _, err := sys.Run(ctx, time.Minute, "ufw", "allow", p); err != nil {
				return "", err
			}
		}
		if _, err := sys.Run(ctx, time.Minute, "ufw", "--force", "enable"); err != nil {
			return "", err
		}
		return "ufw включён, открыты: " + strings.Join(allowed, ", ") + ". Порты Docker ufw не закрывает, их нужно привязать к 127.0.0.1.", nil
	case "fail2ban":
		if err := aptInstall(ctx, "fail2ban"); err != nil {
			return "", err
		}
		if err := os.WriteFile("/etc/fail2ban/jail.d/mansur-sshd.local", []byte("[sshd]\nenabled = true\nmaxretry = 5\nbantime = 1h\n"), 0o644); err != nil {
			return "", err
		}
		if _, err := sys.Run(ctx, time.Minute, "systemctl", "enable", "--now", "fail2ban"); err != nil {
			return "", err
		}
		_, _ = sys.Run(ctx, time.Minute, "systemctl", "restart", "fail2ban")
		return "fail2ban включён для SSH: 5 неудачных попыток — бан на час.", nil
	case "unattended-upgrades":
		if err := aptInstall(ctx, "unattended-upgrades"); err != nil {
			return "", err
		}
		conf := "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"
		if err := os.WriteFile("/etc/apt/apt.conf.d/20auto-upgrades", []byte(conf), 0o644); err != nil {
			return "", err
		}
		return "Автообновления безопасности включены. Перезагрузку сервера агент не делает никогда.", nil
	}
	return "", fmt.Errorf("unknown baseline item %q", item)
}

// ---------------------------------------------------------------------------
// Self-update with signature verification (tech doc 4.3, 9.1)

func selfUpdate(ctx context.Context, u protocol.UpdateArgs) error {
	if ReleasePublicKey == "" {
		return errors.New("this build has no release public key: updates are disabled")
	}
	pub, err := base64.StdEncoding.DecodeString(ReleasePublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid release public key")
	}
	if !strings.HasPrefix(u.URL, "https://") {
		return errors.New("update URL must be https")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.URL, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	bin, err := io.ReadAll(io.LimitReader(resp.Body, 100<<20))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(bin)
	if hex.EncodeToString(sum[:]) != strings.ToLower(u.SHA256) {
		return errors.New("sha256 mismatch")
	}
	sig, err := base64.StdEncoding.DecodeString(u.Signature)
	if err != nil || !ed25519.Verify(pub, bin, sig) {
		return errors.New("release signature is invalid")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	tmp := self + ".new"
	if err := os.WriteFile(tmp, bin, 0o755); err != nil {
		return err
	}
	return os.Rename(tmp, self)
}

// ---------------------------------------------------------------------------

// Uninstall removes everything except backups in S3 (tech doc 4.4).
func Uninstall(ctx context.Context) error {
	// disable while the unit file still exists: `disable --now` on a deleted unit fails
	// and does not stop it (found on a real server 2026-12-19, the agent kept running).
	_, _ = sys.Run(ctx, time.Minute, "systemctl", "disable", "mansur-agent.service")
	for _, p := range []string{"/etc/systemd/system/mansur-agent.service", "/usr/local/lib/mansur", "/var/lib/mansur"} {
		_ = os.RemoveAll(p)
	}
	// /etc/mansur keeps restic.key: without it the backups in S3 cannot be decrypted.
	// /var/log/mansur/audit.log stays on purpose: the record of what the agent did here.
	_ = os.Remove("/etc/mansur/agent.yaml")
	_ = os.Remove("/usr/local/bin/mansur")
	_, _ = sys.Run(ctx, time.Minute, "systemctl", "daemon-reload")
	// Last, and without waiting: when called from the service itself this stops us.
	// A loaded unit stops fine after its file is gone.
	_, _ = sys.Run(ctx, time.Minute, "systemctl", "stop", "--no-block", "mansur-agent.service")
	return nil
}
