package backup

import (
	"reflect"
	"testing"

	"github.com/Mansur-Cloud/mansur-agent/internal/docker"
)

func TestParsePgDatabases(t *testing.T) {
	cases := []struct {
		out, def string
		want     []string
	}{
		{"app\nanalytics\npostgres\n", "app", []string{"app", "analytics"}},
		{"postgres\n", "postgres", []string{"postgres"}},
		{"", "shop", []string{"shop"}},
		{"postgres\nshop\nbilling", "postgres", []string{"postgres", "shop", "billing"}},
	}
	for _, c := range cases {
		if got := parsePgDatabases(c.out, c.def); !reflect.DeepEqual(got, c.want) {
			t.Errorf("parsePgDatabases(%q, %q) = %v, want %v", c.out, c.def, got, c.want)
		}
	}
}

func TestHostPaths(t *testing.T) {
	mounts := []docker.Mount{
		{Type: "volume", Source: "/var/lib/docker/volumes/pg/_data", Destination: "/var/lib/postgresql"},
		{Type: "bind", Source: "/srv/redis", Destination: "/data"},
		{Type: "bind", Source: "/srv/wal", Destination: "/var/lib/mysql/wal"},
		{Type: "tmpfs", Source: "", Destination: "/tmp"},
	}
	for inside, want := range map[string][]string{
		"/data":                         {"/srv/redis"},
		"/var/lib/postgresql/18/docker": {"/var/lib/docker/volumes/pg/_data/18/docker"},
		"/var/lib/mysql":                {"/srv/wal"},
		"/nowhere":                      nil,
	} {
		if got := hostPaths(mounts, inside); !reflect.DeepEqual(got, want) {
			t.Errorf("hostPaths(%q) = %v, want %v", inside, got, want)
		}
	}
}

func TestOverlaps(t *testing.T) {
	dirs := []string{"/srv/pg"}
	for p, want := range map[string]bool{"/srv/pg": true, "/srv/pg/base": true, "/srv": true, "/srv/pgadmin": false, "/opt": false} {
		if got := overlaps(p, dirs); got != want {
			t.Errorf("overlaps(%q) = %v, want %v", p, got, want)
		}
	}
}
