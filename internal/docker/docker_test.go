package docker

import "testing"

func TestProgName(t *testing.T) {
	// supabase/postgres (Nix wrapper), a retitled backend, a full path
	for _, arg := range []string{".postgres-wrapped", "postgres:", "/usr/bin/postgres"} {
		if n := ProgName(arg); n != "postgres" {
			t.Fatalf("ProgName(%q) = %q", arg, n)
		}
	}
}
