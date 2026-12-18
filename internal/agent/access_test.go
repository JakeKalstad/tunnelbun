package agent

import (
	"strings"
	"testing"
	"tunnelbun/internal/core"
)

func TestRestrictedGatewayFirewall(t *testing.T) {
	s := State{ID: "abcdefghijklmnopqrstuv", PublicKey: key(1), Interface: "bun0"}
	p6 := "fd12:3456:789a:1::/64"
	ip6 := func(ip string) string { return core.OverlayIPv6(p6, ip) }
	c := core.Config{Network: "office", Prefix: "10.203.2.0/24", Prefix6: p6, IP: "10.203.2.1", IP6: ip6("10.203.2.1"), Gateway: true, AccessRestricted: true, GatewayDNS: true}
	for i, ip := range []string{"10.203.2.2", "10.203.2.3"} {
		c.Peers = append(c.Peers, core.Peer{PublicKey: key(byte(i + 2)), IP: ip, IP6: ip6(ip)})
	}
	c.AccessRules = []core.AccessGrant{{Source: "10.203.2.2", Source6: ip6("10.203.2.2"), Destination: "10.203.2.3", Destination6: ip6("10.203.2.3"), Protocol: "tcp", Port: 8000}, {Source: "10.203.2.2", Source6: ip6("10.203.2.2"), Destination: c.IP, Destination6: c.IP6, Protocol: "tcp", Port: 8443}}
	rules, e := FirewallRules(s, c, "")
	if e != nil {
		t.Fatal(e)
	}
	for _, want := range []string{`forward iifname "bun0" oifname "bun0" ip saddr 10.203.2.2 ip daddr 10.203.2.3 tcp dport 8000 accept`, `tcp sport 8000 ct direction reply ct state established accept`, `ip6 daddr ` + ip6("10.203.2.3") + ` tcp dport 8000 accept`, `input iifname "bun0" ip saddr 10.203.2.2 ip daddr 10.203.2.1 tcp dport 8443 accept`, `input iifname "bun0" drop`, `forward iifname "bun0" drop`} {
		if !strings.Contains(rules, want) {
			t.Fatal("missing rule", want, rules)
		}
	}
	if strings.Contains(rules, `ip saddr 10.203.2.0/24 ip daddr 10.203.2.0/24 accept`) || strings.Contains(rules, "masquerade") {
		t.Fatal("broad forwarding", rules)
	}
	c.AccessRules[0].Protocol = "tcp;drop"
	if _, e = FirewallRules(s, c, ""); e == nil {
		t.Fatal("unsafe protocol")
	}
}
