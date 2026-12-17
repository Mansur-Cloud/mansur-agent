package backup

import (
	"reflect"
	"testing"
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
