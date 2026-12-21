package agent

import "testing"

func TestRestartableUnit(t *testing.T) {
	for u, want := range map[string]bool{
		"nginx.service": true, "postgresql@16-main.service": true, "systemd-resolved.service": true,
		"": false, "nginx": false, "-x.service": false, "a b.service": false,
		"systemd-reboot.service": false, "systemd-poweroff.service": false, "rescue.service": false,
	} {
		if got := restartableUnit(u); got != want {
			t.Errorf("%q: %v, want %v", u, got, want)
		}
	}
}
