package state

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDBLogin(t *testing.T) {
	EtcDir = t.TempDir()
	if _, _, ok := DBLogin("shop-db"); ok {
		t.Fatal("a login before any was saved")
	}
	if err := SaveDBLogin("shop-db", "backup", "p@ss word"); err != nil {
		t.Fatal(err)
	}
	if u, p, ok := DBLogin("shop-db"); !ok || u != "backup" || p != "p@ss word" {
		t.Fatalf("got %q %q %v", u, p, ok)
	}
	st, _ := os.Stat(filepath.Join(EtcDir, "db", "shop-db"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	if err := SaveDBLogin("shop-db", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := DBLogin("shop-db"); ok {
		t.Fatal("the login was not removed")
	}
	for _, bad := range []string{"", "../agent.yaml", ".hidden", `a\b`} {
		if err := SaveDBLogin(bad, "u", "p"); err == nil {
			t.Errorf("container name %q accepted", bad)
		}
	}
	if err := SaveDBLogin("db", "u", "line1\nline2"); err == nil {
		t.Error("a password with a newline would be read back cut")
	}
}
