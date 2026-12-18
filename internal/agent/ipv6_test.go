package agent

import (
	"strings"
	"testing"
	"tunnelbun/internal/core"
)

func TestDualStackRules(t *testing.T) {
	s := State{ID: "abcdefghijklmnopqrstuv", PublicKey: key(1), Interface: "bun0"}
	c := core.Config{Network: "home", Prefix: "10.203.2.0/24", IP: "10.203.2.1", Prefix6: "fd11:22:33:44::/64", Gateway: true, GatewaySubnet: "192.168.50.0/24", GatewaySubnet6: "fd12:3456:789a:1::/64", GatewayDNS: true, Discovery: true}
	c.IP6 = core.OverlayIPv6(c.Prefix6, c.IP)
	p := core.Peer{PublicKey: key(2), IP: "10.203.2.2"}
	p.IP6 = core.OverlayIPv6(c.Prefix6, p.IP)
	c.Peers = []core.Peer{p}
	if e := ValidateConfig(s, c); e != nil {
		t.Fatal(e)
	}
	b := string(render(s, c))
	if !strings.Contains(b, p.IP6+"/128") {
		t.Fatal(b)
	}
	f, e := FirewallRules(s, c, "eth0")
	if e != nil || !strings.Contains(f, "ip6 daddr "+c.GatewaySubnet6+" masquerade") || !strings.Contains(f, "ip6 daddr "+c.IP6+" udp dport 53 accept") || strings.Contains(f, "::/0") {
		t.Fatal(f, e)
	}
	c.Peers[0].IP6 = c.IP6
	if e = ValidateConfig(s, c); e == nil {
		t.Fatal("IPv6 duplicate accepted")
	}
}
