package agent

import (
	"testing"
	"tunnelbun/internal/core"
)

func TestResolveLAN(t *testing.T) {
	hints := []core.LANHint{{Interface: "eth0", Prefix: "192.168.1.0/24"}, {Interface: "eth0", Prefix: "fd12::/64"}, {Interface: "docker0", Prefix: "172.17.0.0/16"}}
	if got, e := ResolveLAN(hints, "192.168.1.0/24", "fd12::/64"); e != nil || got != "eth0" {
		t.Fatal(got, e)
	}
	if _, e := ResolveLAN(hints, "192.168.1.0/24", "fd13::/64"); e == nil {
		t.Fatal("mismatched family accepted")
	}
	hints = append(hints, core.LANHint{Interface: "eth1", Prefix: "192.168.1.0/24"})
	if _, e := ResolveLAN(hints, "192.168.1.0/24", ""); e == nil {
		t.Fatal("ambiguous LAN selected")
	}
}
