// Package agent is the long-running service (mansur-agent.service).
//
// Rules it lives by (tech doc 3.1, 4.3):
//   - it only makes outbound HTTPS requests; no port is opened on the server;
//   - it executes only the closed list of commands, each signed by the control plane;
//   - it keeps working without the control plane: backups and restarts follow the
//     local schedule, events wait in an on-disk queue.
package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/backup"
	"github.com/Mansur-Cloud/mansur-agent/internal/client"
	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
	"github.com/Mansur-Cloud/mansur-agent/internal/monitor"
	"github.com/Mansur-Cloud/mansur-agent/internal/queue"
	"github.com/Mansur-Cloud/mansur-agent/internal/state"
	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

type Agent struct {
	Version string
	ID      *state.Identity
	Client  *client.Client
	Queue   *queue.Queue

	pub     ed25519.PublicKey
	started time.Time

	cfgMu sync.RWMutex
	cfg   protocol.AgentConfig // server config with local overrides applied

	opMu   sync.Mutex // one heavy operation (backup / restore / test) at a time
	flush  chan struct{}
	cmds   chan protocol.Command
	local  localState
	localM sync.Mutex
}

// localState survives restarts: /var/lib/mansur/agent-state.json
type localState struct {
	LastBackupAt      time.Time `json:"last_backup_at"`
	LastBackupOK      bool      `json:"last_backup_ok"`
	LastBackupBytes   int64     `json:"last_backup_bytes"`
	LastRestoreTestAt time.Time `json:"last_restore_test_at"`
	LastQuickTestAt   time.Time `json:"last_quick_test_at"`
	LastForgetAt      time.Time `json:"last_forget_at"`
	ProposalHash      string    `json:"proposal_hash"`
	SeenCommands      []int64   `json:"seen_commands"` // replay protection
}

func New(version string, id *state.Identity) (*Agent, error) {
	pub, err := base64.StdEncoding.DecodeString(id.CommandPublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("agent.yaml: invalid command_public_key")
	}
	a := &Agent{Version: version, ID: id, Client: client.New(id.API, id.AgentKey, version),
		Queue: queue.Open(state.VarDir), pub: pub, started: time.Now(),
		flush: make(chan struct{}, 1), cmds: make(chan protocol.Command, 32)}
	if cfg, err := state.LoadConfig(); err == nil {
		a.setConfig(*cfg)
	}
	a.loadLocal()
	return a, nil
}

func (a *Agent) Config() protocol.AgentConfig {
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	return a.cfg
}

func (a *Agent) setConfig(serverCfg protocol.AgentConfig) {
	a.cfgMu.Lock()
	a.cfg = a.ID.Overrides.Apply(serverCfg)
	a.cfgMu.Unlock()
}

func (a *Agent) loadLocal() {
	b, err := os.ReadFile(filepath.Join(state.VarDir, "agent-state.json"))
	if err == nil {
		_ = json.Unmarshal(b, &a.local)
	}
}

func (a *Agent) saveLocal(fn func(*localState)) {
	a.localM.Lock()
	defer a.localM.Unlock()
	fn(&a.local)
	b, _ := json.MarshalIndent(a.local, "", "  ")
	_ = os.WriteFile(filepath.Join(state.VarDir, "agent-state.json"), b, 0o600)
}

func (a *Agent) getLocal() localState {
	a.localM.Lock()
	defer a.localM.Unlock()
	return a.local
}

// Emit queues an event for delivery.
func (a *Agent) Emit(e protocol.Event) {
	a.Queue.Push(e)
}

// EmitNow queues and asks for an immediate flush (backups, restore tests: the user waits for them).
func (a *Agent) EmitNow(e protocol.Event) {
	a.Queue.Push(e)
	select {
	case a.flush <- struct{}{}:
	default:
	}
}

// Run blocks until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	slog.Info("mansur agent starting", "version", a.Version, "server_id", a.ID.ServerID, "api", a.ID.API)
	a.Emit(protocol.Event{Kind: protocol.EventAgentStarted, Message: a.Version})
	a.refreshConfig(ctx)

	var wg sync.WaitGroup
	start := func(fn func(context.Context)) {
		wg.Add(1)
		go func() { defer wg.Done(); fn(ctx) }()
	}
	start(a.heartbeatLoop)
	start(a.flushLoop)
	start(a.pollLoop)
	start(a.commandWorker)
	start(a.configLoop)
	start(a.scheduleLoop)
	start(a.discoverLoop)
	start(monitor.New(a.Emit, a.Config).Run)
	wg.Wait()
	return nil
}

func every(ctx context.Context, d time.Duration, fn func()) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fn()
		}
	}
}

// backoff sleeps with jitter; returns false when ctx is done.
func backoff(ctx context.Context, attempt int) bool {
	d := time.Duration(1<<min(attempt, 6)) * time.Second
	d += time.Duration(rand.IntN(1000)) * time.Millisecond //nolint:gosec // retry jitter
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// ---------------------------------------------------------------------------

func (a *Agent) fingerprint(ctx context.Context) protocol.Fingerprint {
	fp := sys.Fingerprint(a.Version)
	if cs, err := docker.List(ctx); err == nil {
		for _, c := range cs {
			if c.State == "running" {
				fp.Containers = append(fp.Containers, protocol.Container{Name: c.Name, Image: c.Image})
			}
		}
	}
	return fp
}

func (a *Agent) heartbeatLoop(ctx context.Context) {
	send := func() {
		hb := protocol.Heartbeat{AgentVersion: a.Version, UptimeS: int64(time.Since(a.started).Seconds()),
			ConfigVersion: a.Config().Version, QueueLen: a.Queue.Len(), Fingerprint: a.fingerprint(ctx)}
		c, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		if err := a.Client.Heartbeat(c, hb); err != nil {
			slog.Warn("heartbeat failed", "err", err)
		}
	}
	send()
	every(ctx, time.Minute, send)
}

func (a *Agent) flushLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		a.flushEvents(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-a.flush:
		}
	}
}

func (a *Agent) flushEvents(ctx context.Context) {
	for a.Queue.Len() > 0 {
		batch := a.Queue.Peek(protocol.MaxEventsPerBatch)
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := a.Client.Events(c, batch)
		cancel()
		if err != nil {
			slog.Warn("events delivery failed, will retry", "queued", a.Queue.Len(), "err", err)
			return
		}
		a.Queue.Ack(len(batch))
	}
}

// exit is os.Exit, replaced in tests.
var exit = os.Exit

// identityReplaced reports whether /etc/mansur/agent.yaml now holds another agent key,
// or is gone (uninstalled): either way this process must not keep running.
func (a *Agent) identityReplaced() bool {
	id, err := state.LoadIdentity()
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	return err == nil && id.AgentKey != a.ID.AgentKey
}

func (a *Agent) pollLoop(ctx context.Context) {
	attempt := 0
	for ctx.Err() == nil {
		cmds, err := a.Client.Commands(ctx, 30*time.Second)
		if err != nil {
			var he *client.HTTPError
			if errors.As(err, &he) && he.Code == 401 {
				if a.identityReplaced() {
					// `mansur connect` ran again while we were running (a reinstall): the old key
					// is revoked and the new one is on disk. systemd (Restart=always) starts us again.
					slog.Warn("agent key on disk changed or removed (reinstall or uninstall), exiting")
					exit(3)
					return
				}
				slog.Error("agent key rejected (revoked?). Run `mansur connect` again or `mansur uninstall`.")
			}
			attempt++
			if !backoff(ctx, attempt) {
				return
			}
			continue
		}
		attempt = 0
		for _, c := range cmds {
			a.cmds <- c
		}
	}
}

func (a *Agent) commandWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case c := <-a.cmds:
			res := a.execute(ctx, c)
			for i := 0; i < 5; i++ {
				rc, cancel := context.WithTimeout(ctx, 20*time.Second)
				err := a.Client.Result(rc, c.ID, res)
				cancel()
				if err == nil || !backoff(ctx, i) {
					break
				}
			}
		}
	}
}

func (a *Agent) refreshConfig(ctx context.Context) {
	c, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	sc, err := a.Client.Config(c, a.Config().Version)
	if err != nil {
		slog.Warn("config refresh failed, using cached config", "err", err)
		return
	}
	if sc == nil {
		return // unchanged
	}
	cfg, err := a.verifyConfig(sc)
	if err != nil {
		slog.Error("config refused, using cached config", "err", err)
		return
	}
	a.applyServerConfig(*cfg)
}

// verifyConfig checks the config response like a command (ADR-002): signed by the pinned
// key, for this server, fresh. Only then is it decoded.
func (a *Agent) verifyConfig(sc *client.SignedConfig) (*protocol.AgentConfig, error) {
	if err := protocol.VerifyConfig(a.pub, a.ID.ServerID, sc.Signature, sc.SignedAt, sc.Body, time.Now()); err != nil {
		return nil, err
	}
	var cfg protocol.AgentConfig
	if err := json.Unmarshal(sc.Body, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (a *Agent) applyServerConfig(cfg protocol.AgentConfig) {
	_ = state.SaveConfig(&cfg)
	a.setConfig(cfg)
	slog.Info("config applied", "version", cfg.Version, "mode", cfg.Mode, "sources", len(cfg.Backup.Sources))
}

func (a *Agent) configLoop(ctx context.Context) {
	every(ctx, 5*time.Minute, func() { a.refreshConfig(ctx) })
}

// ---------------------------------------------------------------------------
// Backup schedule: works offline from the cached config (tech doc 3.1)

func (a *Agent) scheduleLoop(ctx context.Context) {
	every(ctx, time.Minute, func() {
		cfg := a.Config()
		b := cfg.Backup
		if !b.Enabled || !b.Confirmed || b.Repository == "" {
			return
		}
		now := time.Now()
		due := time.Date(now.Year(), now.Month(), now.Day(), b.Hour, b.Minute, 0, 0, time.Local)
		if now.Before(due) {
			due = due.AddDate(0, 0, -1)
		}
		if loc := a.getLocal(); loc.LastBackupAt.Before(due) {
			a.runBackup(ctx, "schedule")
		}
	})
}

func (a *Agent) runBackup(ctx context.Context, trigger string) protocol.BackupResult {
	a.opMu.Lock()
	defer a.opMu.Unlock()
	cfg := a.Config()
	loc := a.getLocal()
	// first backup -> immediate full restore test: the "aha" moment within 15 minutes (tech doc 10.1)
	days := cfg.Backup.RestoreTestEveryDays
	if days == 0 {
		days = 30
	}
	fullDue := loc.LastRestoreTestAt.IsZero() || time.Since(loc.LastRestoreTestAt) > time.Duration(days)*24*time.Hour
	lastAny := loc.LastRestoreTestAt
	if loc.LastQuickTestAt.After(lastAny) {
		lastAny = loc.LastQuickTestAt
	}
	quickDue := !fullDue && cfg.Backup.QuickTestEveryDays > 0 &&
		time.Since(lastAny) > time.Duration(cfg.Backup.QuickTestEveryDays)*24*time.Hour

	slog.Info("backup started", "trigger", trigger, "quick_test", quickDue)
	var res protocol.BackupResult
	var quick protocol.RestoreTestResult
	if quickDue {
		res, quick = backup.RunVerified(ctx, cfg.Backup, trigger)
	} else {
		res = backup.Run(ctx, cfg.Backup, trigger)
	}
	a.saveLocal(func(s *localState) {
		s.LastBackupAt = time.Now()
		s.LastBackupOK = res.OK
		if res.OK {
			s.LastBackupBytes = res.BytesTotal
		}
	})
	data, _ := json.Marshal(res)
	a.EmitNow(protocol.Event{Kind: protocol.EventBackupFinished, Data: data, Message: res.Error})
	slog.Info("backup finished", "ok", res.OK, "snapshot", res.SnapshotID, "err", res.Error)
	if !res.OK {
		return res // a failed backup is its own incident; the quick test is retried next night
	}
	switch {
	case fullDue:
		a.restoreTestLocked(ctx, cfg)
	case quickDue:
		a.saveLocal(func(s *localState) { s.LastQuickTestAt = time.Now() })
		a.emitRestoreTest(quick)
	}
	if time.Since(loc.LastForgetAt) > 7*24*time.Hour {
		r, err := backup.NewRestic(cfg.Backup)
		if err == nil {
			if err := r.Forget(ctx, cfg.Backup.Retention); err != nil {
				// expected when the bucket key has no delete right (ADR-011): retention then runs provider-side
				slog.Warn("retention (forget) failed", "err", err)
			}
		}
		a.saveLocal(func(s *localState) { s.LastForgetAt = time.Now() })
	}
	return res
}

// restoreTestLocked runs the full restore test (downloads the latest snapshot).
func (a *Agent) restoreTestLocked(ctx context.Context, cfg protocol.AgentConfig) protocol.RestoreTestResult {
	slog.Info("full restore test started")
	rt := backup.RestoreTest(ctx, cfg.Backup, a.getLocal().LastBackupBytes)
	a.saveLocal(func(s *localState) { s.LastRestoreTestAt = time.Now() })
	a.emitRestoreTest(rt)
	return rt
}

func (a *Agent) emitRestoreTest(rt protocol.RestoreTestResult) {
	data, _ := json.Marshal(rt)
	a.EmitNow(protocol.Event{Kind: protocol.EventRestoreTest, Data: data, Message: rt.Error})
	slog.Info("restore test finished", "kind", rt.Kind, "ok", rt.OK, "tables", rt.TablesChecked, "err", rt.Error)
}

// discoverLoop proposes a backup plan and re-proposes when new databases appear.
func (a *Agent) discoverLoop(ctx context.Context) {
	run := func() {
		cfg := a.Config()
		if cfg.Mode == protocol.ModeObserve || cfg.Version == "" {
			return
		}
		sources, notes := backup.Discover(ctx)
		keys := make([]string, 0, len(sources)+len(notes))
		for _, s := range sources {
			keys = append(keys, s.Key())
		}
		sort.Strings(keys)
		keys = append(keys, notes...)           // a new note (a database we cannot reach) is news too
		hash := "v1:" + strings.Join(keys, "|") // prefix: an empty plan must differ from "never proposed"
		if hash == a.getLocal().ProposalHash {
			return
		}
		data, _ := json.Marshal(protocol.PlanProposal{Sources: sources, Notes: notes})
		a.EmitNow(protocol.Event{Kind: protocol.EventPlanProposed, Data: data})
		a.saveLocal(func(s *localState) { s.ProposalHash = hash })
	}
	// give the config a moment to arrive on first start
	select {
	case <-ctx.Done():
		return
	case <-time.After(5 * time.Second):
	}
	run()
	every(ctx, 10*time.Minute, run) // cheap: only docker inspect; re-proposes when databases appear
}
