// Package monitor runs the local checks (tech doc 6.1) and auto-restarts (6.2).
// It only emits events on state changes; the control plane turns them into incidents.
package monitor

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/internal/check"
	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
	"github.com/Mansur-Cloud/mansur-agent/internal/sys"
	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

type Monitor struct {
	Emit   func(protocol.Event)
	Config func() protocol.AgentConfig

	mu       sync.Mutex
	states   map[string]string      // check key -> last reported state
	streak   map[string]int         // consecutive bad results
	restarts map[string][]time.Time // auto-restart history per container/unit
	gaveUp   map[string]bool
	lastRun  map[string]bool // container was running on the previous tick
	disk     map[string][]sample
	memHigh  time.Time
	lastOOM  time.Time
}

type sample struct {
	t    time.Time
	used float64 // bytes used
}

func New(emit func(protocol.Event), cfg func() protocol.AgentConfig) *Monitor {
	return &Monitor{Emit: emit, Config: cfg, states: map[string]string{}, streak: map[string]int{},
		restarts: map[string][]time.Time{}, gaveUp: map[string]bool{}, lastRun: map[string]bool{},
		disk: map[string][]sample{}, lastOOM: time.Now()}
}

// Run starts all loops and blocks until ctx is done.
func (m *Monitor) Run(ctx context.Context) {
	var wg sync.WaitGroup
	loop := func(every time.Duration, fn func(context.Context)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				func() {
					defer func() {
						if r := recover(); r != nil {
							slog.Error("monitor panic", "recover", r)
						}
					}()
					fn(ctx)
				}()
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
	}
	loop(30*time.Second, m.containers)
	loop(time.Minute, m.units)
	loop(time.Minute, m.http)
	loop(time.Minute, m.memory)
	loop(5*time.Minute, m.disks)
	loop(24*time.Hour, m.ssl)
	wg.Wait()
}

// report emits an event only when the state changes.
func (m *Monitor) report(key, state, msg, logs string) {
	m.mu.Lock()
	prev, seen := m.states[key]
	m.states[key] = state
	m.mu.Unlock()
	if prev == state || (!seen && state == protocol.StateOK) {
		return
	}
	m.Emit(protocol.Event{Kind: protocol.EventCheckState, Check: key, State: state, Message: msg, Logs: logs})
}

// bad counts consecutive failures; returns the streak.
func (m *Monitor) bad(key string, failed bool) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !failed {
		m.streak[key] = 0
		return 0
	}
	m.streak[key]++
	return m.streak[key]
}

// ---------------------------------------------------------------------------
// Containers: running and healthy, 2 checks in a row (30 s)

func ignored(cfg protocol.AgentConfig, name string) bool {
	for _, n := range cfg.IgnoredContainers {
		if n == name {
			return true
		}
	}
	return strings.HasPrefix(name, "mansur-rt-") // our throwaway restore-test containers
}

func (m *Monitor) containers(ctx context.Context) {
	if !docker.Available(ctx) {
		return
	}
	list, err := docker.List(ctx)
	if err != nil {
		return
	}
	cfg := m.Config()
	for _, c := range list {
		if ignored(cfg, c.Name) {
			continue
		}
		key := "container:" + c.Name
		m.mu.Lock()
		wasRunning := m.lastRun[c.Name]
		m.lastRun[c.Name] = c.State == "running"
		m.mu.Unlock()

		crashed := (c.State == "exited" || c.State == "dead") && wasRunning && c.ExitCode != 0 && c.ExitCode != 143
		unhealthy := c.State == "running" && c.Health == "unhealthy"
		looping := c.State == "restarting"
		if !crashed && !unhealthy && !looping {
			if c.State == "running" && c.Health != "starting" {
				m.mu.Lock()
				m.gaveUp[key] = false
				m.mu.Unlock()
				m.bad(key, false)
				m.report(key, protocol.StateOK, "контейнер "+c.Name+" работает", "")
			}
			continue
		}
		if n := m.bad(key, true); n < 2 && !crashed {
			continue // 2 checks in a row for unhealthy (tech doc 6.1)
		}
		what := "упал"
		if unhealthy {
			what = "не отвечает на healthcheck"
		} else if looping {
			what = "перезапускается по кругу"
		}
		m.restart(ctx, cfg, key, "контейнер "+c.Name+" "+what, func(ctx context.Context) (string, error) {
			logs := docker.Logs(ctx, c.Name, 100)
			if looping {
				return logs, fmt.Errorf("docker уже перезапускает его")
			}
			return logs, docker.Restart(ctx, c.Name)
		})
	}
}

// restart applies the restart policy: no more than MaxRestarts within WindowMin,
// then stop and tell the human (tech doc 6.2). Logs are captured BEFORE restart.
func (m *Monitor) restart(ctx context.Context, cfg protocol.AgentConfig, key, what string, do func(context.Context) (string, error)) {
	m.mu.Lock()
	if m.gaveUp[key] {
		m.mu.Unlock()
		return
	}
	window := time.Duration(cfg.Restart.WindowMin) * time.Minute
	if window == 0 {
		window = 15 * time.Minute
	}
	maxR := cfg.Restart.MaxRestarts
	if maxR == 0 {
		maxR = 3
	}
	var recent []time.Time
	for _, t := range m.restarts[key] {
		if time.Since(t) < window {
			recent = append(recent, t)
		}
	}
	m.restarts[key] = recent
	limitHit := len(recent) >= maxR
	m.mu.Unlock()

	if !cfg.Restart.Enabled {
		logs := lastLogs(ctx, key)
		m.report(key, protocol.StateCrit, what+" (автоперезапуск выключен)", logs)
		return
	}
	if limitHit {
		m.mu.Lock()
		m.gaveUp[key] = true
		m.states[key] = protocol.StateCrit
		m.mu.Unlock()
		m.Emit(protocol.Event{Kind: protocol.EventServiceRestarted, Check: key, State: protocol.StateCrit,
			Message: fmt.Sprintf("%s: %d перезапуска за %d мин не помогли, остановился и жду человека", what, len(recent), int(window.Minutes())),
			Logs:    lastLogs(ctx, key)})
		return
	}
	logs, err := do(ctx)
	m.mu.Lock()
	m.restarts[key] = append(m.restarts[key], time.Now())
	m.mu.Unlock()
	if err != nil {
		m.report(key, protocol.StateCrit, what+", перезапустить не удалось: "+err.Error(), logs)
		return
	}
	m.mu.Lock()
	m.states[key] = protocol.StateOK // the next healthy tick must not report a change again
	m.mu.Unlock()
	m.Emit(protocol.Event{Kind: protocol.EventServiceRestarted, Check: key, State: protocol.StateOK, AutoFixed: true,
		Message: what + " и перезапущен автоматически", Logs: logs})
}

func lastLogs(ctx context.Context, key string) string {
	if name, ok := strings.CutPrefix(key, "container:"); ok {
		return docker.Logs(ctx, name, 100)
	}
	if unit, ok := strings.CutPrefix(key, "unit:"); ok {
		out, _ := sys.Run(ctx, 10*time.Second, "journalctl", "-u", unit, "-n", "100", "--no-pager", "-q")
		return out
	}
	return ""
}

// ---------------------------------------------------------------------------
// systemd services: failed units are restarted the same way (tech doc 6.2)

func (m *Monitor) units(ctx context.Context) {
	if !sys.Has("systemctl") {
		return
	}
	out, err := sys.Run(ctx, 10*time.Second, "systemctl", "list-units", "--type=service", "--state=failed", "--plain", "--no-legend")
	if err != nil {
		return
	}
	failed := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "mansur") {
			continue
		}
		unit := strings.TrimPrefix(f[0], "●")
		failed[unit] = true
		key := "unit:" + unit
		cfg := m.Config()
		m.restart(ctx, cfg, key, "служба "+unit+" упала", func(ctx context.Context) (string, error) {
			logs := lastLogs(ctx, key)
			_, err := sys.Run(ctx, 2*time.Minute, "systemctl", "restart", unit)
			return logs, err
		})
	}
	// failed units that recovered
	m.mu.Lock()
	var recovered []string
	for key, st := range m.states {
		if unit, ok := strings.CutPrefix(key, "unit:"); ok && st != protocol.StateOK && !failed[unit] {
			recovered = append(recovered, key)
		}
	}
	m.mu.Unlock()
	for _, key := range recovered {
		m.mu.Lock()
		m.gaveUp[key] = false
		m.mu.Unlock()
		m.report(key, protocol.StateOK, "служба "+strings.TrimPrefix(key, "unit:")+" снова работает", "")
	}
}

// ---------------------------------------------------------------------------
// HTTP: 60 s, 3 failures in a row or > 5 s

func (m *Monitor) http(ctx context.Context) {
	for _, hc := range m.Config().HTTPChecks {
		key := "http:" + hc.URL
		timeout := time.Duration(hc.TimeoutS) * time.Second
		if timeout == 0 {
			timeout = 5 * time.Second
		}
		c, cancel := context.WithTimeout(ctx, timeout+5*time.Second)
		req, err := http.NewRequestWithContext(c, http.MethodGet, hc.URL, nil)
		var problem string
		start := time.Now()
		if err == nil {
			req.Header.Set("User-Agent", "mansur-agent (uptime check)")
			resp, err2 := http.DefaultClient.Do(req)
			switch {
			case err2 != nil:
				problem = "не отвечает: " + shortErr(err2)
			case resp.StatusCode >= 500:
				problem = fmt.Sprintf("отвечает ошибкой %d", resp.StatusCode)
			case time.Since(start) > timeout:
				problem = fmt.Sprintf("отвечает слишком долго (%.1f с)", time.Since(start).Seconds())
			}
			if resp != nil {
				resp.Body.Close()
			}
		}
		cancel()
		if n := m.bad(key, problem != ""); n >= 3 {
			m.report(key, protocol.StateCrit, hc.URL+" "+problem, "")
		} else if n == 0 {
			m.report(key, protocol.StateOK, hc.URL+" снова отвечает", "")
		}
	}
}

// resolveGoneMounts closes alerts of disks that are no longer mounted (an unplugged volume
// would otherwise stay "full" forever).
func (m *Monitor) resolveGoneMounts(mounts []string) {
	present := map[string]bool{}
	for _, mt := range mounts {
		present["disk:"+mt] = true
	}
	m.mu.Lock()
	var gone []string
	for key, state := range m.states {
		if strings.HasPrefix(key, "disk:") && !present[key] && state != protocol.StateOK {
			gone = append(gone, key)
		}
	}
	m.mu.Unlock()
	for _, key := range gone {
		m.report(key, protocol.StateOK, "раздел "+strings.TrimPrefix(key, "disk:")+" отключён, следить за ним больше не нужно", "")
	}
}

func shortErr(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "deadline exceeded") || strings.Contains(s, "Timeout"):
		return "таймаут"
	case strings.Contains(s, "connection refused"):
		return "соединение отклонено"
	}
	return sys.Tail(s, 120)
}

// ---------------------------------------------------------------------------
// Disk: 5 min, > 85% or full within 48 h by trend

func (m *Monitor) disks(ctx context.Context) {
	now := time.Now()
	mounts := sys.Mounts()
	m.resolveGoneMounts(mounts)
	for _, mount := range mounts {
		d, err := sys.Disk(mount)
		if err != nil || d.TotalBytes == 0 {
			continue
		}
		used := float64(d.TotalBytes - d.FreeBytes)
		m.mu.Lock()
		hist := append(m.disk[mount], sample{now, used})
		for len(hist) > 0 && now.Sub(hist[0].t) > 24*time.Hour {
			hist = hist[1:]
		}
		m.disk[mount] = hist
		m.mu.Unlock()

		key := "disk:" + mount
		hours := hoursToFull(hist, float64(d.TotalBytes))
		switch {
		case d.UsedPct >= 95 || (hours > 0 && hours < 24):
			msg := fmt.Sprintf("диск %s заполнен на %.0f%%", mount, d.UsedPct)
			if hours > 0 && hours < 24 {
				msg += fmt.Sprintf(", при таком росте закончится через %.0f ч", hours)
			}
			m.report(key, protocol.StateCrit, msg, "")
		case d.UsedPct >= 85 || (hours > 0 && hours < 48):
			msg := fmt.Sprintf("диск %s заполнен на %.0f%%", mount, d.UsedPct)
			if hours > 0 && hours < 48 {
				msg += fmt.Sprintf(", заполнится примерно через %.0f ч", hours)
			}
			m.report(key, protocol.StateWarn, msg, "")
		default:
			m.report(key, protocol.StateOK, fmt.Sprintf("на диске %s снова достаточно места (%.0f%%)", mount, d.UsedPct), "")
		}
	}
}

// hoursToFull: linear regression over the last 24 h; needs at least 1 h of data. -1 if not growing.
func hoursToFull(h []sample, total float64) float64 {
	if len(h) < 12 || h[len(h)-1].t.Sub(h[0].t) < time.Hour {
		return -1
	}
	var sx, sy, sxx, sxy float64
	t0 := h[0].t
	for _, s := range h {
		x := s.t.Sub(t0).Hours()
		sx += x
		sy += s.used
		sxx += x * x
		sxy += x * s.used
	}
	n := float64(len(h))
	slope := (n*sxy - sx*sy) / (n*sxx - sx*sx) // bytes per hour
	if slope <= 0 {
		return -1
	}
	return (total - h[len(h)-1].used) / slope
}

// ---------------------------------------------------------------------------
// Memory: OOM in the kernel log, RAM > 95% for 10 minutes

func (m *Monitor) memory(ctx context.Context) {
	mi := sys.MemInfo()
	if total := mi["MemTotal"]; total > 0 {
		usedPct := float64(total-mi["MemAvailable"]) / float64(total) * 100
		if usedPct > 95 {
			if m.memHigh.IsZero() {
				m.memHigh = time.Now()
			}
			if time.Since(m.memHigh) >= 10*time.Minute {
				m.report("mem", protocol.StateWarn, fmt.Sprintf("память занята на %.0f%% уже %d мин", usedPct, int(time.Since(m.memHigh).Minutes())), "")
			}
		} else {
			m.memHigh = time.Time{}
			m.report("mem", protocol.StateOK, "память в норме", "")
		}
	}
	since := m.lastOOM
	m.lastOOM = time.Now()
	out, err := sys.Run(ctx, 15*time.Second, "journalctl", "-k", "--since", since.Format("2006-01-02 15:04:05"), "--no-pager", "-q", "-g", "Out of memory: Killed process")
	if err != nil || out == "" {
		return
	}
	lines := strings.Split(out, "\n")
	// A one-off event, not a state: recorded as an incident that is already over, sent silently
	// with the kernel lines. If the process does not come back, the container check catches it.
	m.Emit(protocol.Event{Kind: protocol.EventServiceRestarted, Check: "mem.oom", State: protocol.StateWarn, AutoFixed: true,
		Message: fmt.Sprintf("ядро убило процесс из-за нехватки памяти (%d раз)", len(lines)), Logs: sys.Tail(out, 2000)})
}

// ---------------------------------------------------------------------------
// SSL: daily, < 14 days

func (m *Monitor) ssl(ctx context.Context) {
	expiry := map[string]time.Time{}
	// by domain: the certificate the server actually presents (any issuer, any proxy)
	var urls []string
	for _, hc := range m.Config().HTTPChecks {
		urls = append(urls, hc.URL)
	}
	for _, d := range check.Domains(ctx, urls) {
		if until, err := check.CertExpiryByDomain(ctx, d); err == nil {
			expiry[d] = until
		}
	}
	// certificate files not reachable by a domain (e.g. a service on another port)
	for _, p := range check.CertFiles() {
		if name, until, err := check.CertExpiry(p); err == nil {
			if _, ok := expiry[name]; !ok {
				expiry[name] = until
			}
		}
	}
	for name, until := range expiry {
		key := "ssl:" + name
		left := time.Until(until)
		switch {
		case left < 0:
			m.report(key, protocol.StateCrit, "SSL-сертификат "+name+" истёк", "")
		case left < 14*24*time.Hour:
			m.report(key, protocol.StateWarn, fmt.Sprintf("SSL-сертификат %s истекает через %d дн.", name, int(left.Hours()/24)), "")
		default:
			m.report(key, protocol.StateOK, "SSL-сертификат "+name+" продлён", "")
		}
	}
}
