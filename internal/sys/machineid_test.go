package sys

import "testing"

func TestMachineIDIsHashed(t *testing.T) {
	raw := "4c4c4544003510398030b4c04f4e5a32\n"
	id := MachineID(raw)
	if len(id) != 32 || id == raw || id != MachineID("4c4c4544003510398030b4c04f4e5a32") {
		t.Fatalf("bad machine id %q", id)
	}
	if MachineID("  \n") != "" {
		t.Fatal("empty machine-id must give empty id")
	}
}
