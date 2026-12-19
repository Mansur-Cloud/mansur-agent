package monitor

import (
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
