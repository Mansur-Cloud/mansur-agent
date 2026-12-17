package monitor

import (
	"testing"
	"time"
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
