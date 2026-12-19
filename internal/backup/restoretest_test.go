package backup

import "testing"

// The throwaway restore server fits the host: half of free memory within 256 MB–1 GB,
// and room on Docker's disk for the loaded copy and, if missing, the image.
func TestCheckLimits(t *testing.T) {
	const mb = 1 << 20
	for _, c := range []struct{ avail, want int64 }{
		{374 * mb, 256 * mb}, // the 2 GB test server
		{1200 * mb, 600 * mb},
		{8 << 30, 1 << 30},
	} {
		if got := checkMemLimit(c.avail); got != c.want {
			t.Errorf("checkMemLimit(%d MB) = %d MB, want %d MB", c.avail/mb, got/mb, c.want/mb)
		}
	}
	if got := checkDiskNeed(100*mb, true); got != 812*mb {
		t.Errorf("image present: %d MB", got/mb)
	}
	if got := checkDiskNeed(100*mb, false); got != 1836*mb {
		t.Errorf("image to pull: %d MB", got/mb)
	}
}
