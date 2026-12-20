package monitor

import (
	"errors"
	"testing"
	"time"

	"github.com/Mansur-Cloud/mansur-agent/protocol"
)

func TestHoursToFull(t *testing.T) {
	start := time.Now().Add(-2 * time.Hour)
	var h []sample
	// 1 GB per hour growth, 10 GB free at the end
	for i := 0; i <= 24; i++ {
		h = append(h, sample{start.Add(time.Duration(i) * 5 * time.Minute), float64(80<<30) + float64(i)*float64(1<<30)/12})
	}
	total := h[len(h)-1].used + float64(10<<30)
	got := hoursToFull(h, total)
	if got < 9.5 || got > 10.5 {
		t.Errorf("hours to full: %.1f, want ~10", got)
	}
	if hoursToFull(h[:3], total) != -1 {
		t.Error("too little data must give -1")
	}
}

// A full test volume that was unmounted stayed "full" (found on a real server 2026-12-19).
func TestGoneMountResolved(t *testing.T) {
	var got []protocol.Event
	m := New(func(e protocol.Event) { got = append(got, e) }, func() protocol.AgentConfig { return protocol.AgentConfig{} })
	m.states["disk:/mnt/test"] = protocol.StateCrit
	m.states["disk:/"] = protocol.StateOK
	m.resolveGoneMounts([]string{"/"})
	if len(got) != 1 || got[0].Check != "disk:/mnt/test" || got[0].State != protocol.StateOK {
		t.Fatalf("events: %+v", got)
	}
	m.resolveGoneMounts([]string{"/"})
	if len(got) != 1 {
		t.Fatal("resolved twice")
	}
}

// After an agent restart the first OK is sent: it closes an incident opened before the
// restart, so the next crash of the same container opens a new one with a notification
// (test server 2026-12-19: a crash in observe mode only edited a 50-minute-old message).
func TestFirstOKAfterStartIsSent(t *testing.T) {
	var got []protocol.Event
	m := New(func(e protocol.Event) { got = append(got, e) }, func() protocol.AgentConfig { return protocol.AgentConfig{} })
	m.report("container:web", protocol.StateOK, "контейнер web работает", "")
	m.report("container:web", protocol.StateOK, "контейнер web работает", "")
	if len(got) != 1 || got[0].State != protocol.StateOK {
		t.Fatalf("events: %+v", got)
	}
}

// A container or certificate that disappeared closes its problem once and is forgotten:
// a new container with the same name starts clean.
func TestGoneContainerAndCertResolved(t *testing.T) {
	var got []protocol.Event
	m := New(func(e protocol.Event) { got = append(got, e) }, func() protocol.AgentConfig { return protocol.AgentConfig{} })
	m.states["container:crash"] = protocol.StateCrit
	m.gaveUp["container:crash"] = true
	m.lastRun["crash"] = true
	m.states["container:web"] = protocol.StateOK
	m.states["ssl:old.example"] = protocol.StateWarn

	note := func(_, name string) string {
		return "контейнера " + name + " больше нет на сервере"
	}
	m.resolveGone("container:", map[string]bool{"container:web": true}, note)
	if len(got) != 1 || got[0].Check != "container:crash" || got[0].State != protocol.StateOK ||
		got[0].Message != "контейнера crash больше нет на сервере" {
		t.Fatalf("events: %+v", got)
	}
	if _, ok := m.states["container:crash"]; ok || m.gaveUp["container:crash"] || m.lastRun["crash"] {
		t.Fatal("gone container not forgotten")
	}
	m.resolveGone("container:", map[string]bool{"container:web": true}, note)
	if len(got) != 1 {
		t.Fatal("resolved twice")
	}
	m.resolveGone("ssl:", map[string]bool{}, func(_, name string) string { return name })
	if len(got) != 2 || got[1].Check != "ssl:old.example" {
		t.Fatalf("ssl: %+v", got)
	}
}

func TestFreeGB(t *testing.T) {
	for b, want := range map[uint64]string{340 << 20: "340 МБ", 6979321856: "6,5 ГБ", 1 << 30: "1,0 ГБ"} {
		if got := freeGB(b); got != want {
			t.Errorf("freeGB(%d) = %q, want %q", b, got, want)
		}
	}
}

func TestShortErrWithoutGoPrefix(t *testing.T) {
	for in, want := range map[string]string{
		`Get "https://shop.ru": EOF`:                                                          "EOF",
		`Get "https://shop.ru": dial tcp: lookup shop.ru: no such host`:                       "домен не найден",
		`Get "https://shop.ru": tls: failed to verify certificate: x509: certificate expired`: "ошибка SSL-сертификата",
	} {
		if got := shortErr(errors.New(in)); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}
