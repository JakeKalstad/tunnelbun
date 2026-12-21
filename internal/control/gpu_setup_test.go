package control

import "testing"

func TestGPUInventoryBounds(t *testing.T) {
	for _, g := range []gpuInventory{{}, {State: "permission"}, {State: "reported"}, {State: "reported", Total: 2, Ready: 1, Nodes: 1}} {
		if !g.Valid() {
			t.Fatal(g)
		}
	}
	for _, g := range []gpuInventory{{State: "unknown"}, {State: "permission", Ready: 1}, {State: "reported", Total: 1, Ready: 2, Nodes: 1}, {State: "reported", Total: 1, Ready: 1}, {State: "reported", Total: 1, Nodes: 1}, {State: "reported", Total: 16385}} {
		if g.Valid() {
			t.Fatal("invalid accepted", g)
		}
	}
	if (gpuInventory{}).Blocked() || !(gpuInventory{State: "reported"}).Blocked() {
		t.Fatal("unknown and zero must differ")
	}
}
