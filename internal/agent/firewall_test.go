package agent

import (
	"strings"
	"testing"
	"time"
	"tunnelbun/internal/core"
)

func TestGatewayFirewall(t *testing.T) {
	s := State{ID: "abcdefghijklmnopqrstuv", PublicKey: key(1), Interface: "bun0"}
	c := core.Config{Network: "office", Prefix: "172.20.1.0/27", IP: "172.20.1.1", Gateway: true, GatewaySubnet: "192.168.50.0/24", GatewayDNS: true}
	rules, e := FirewallRules(s, c, "enp3s0")
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{`iifname "bun0" oifname "enp3s0" ip saddr 172.20.1.0/27 ip daddr 192.168.50.0/24 accept`, `ip daddr 192.168.50.0/24 masquerade`, `ct state established,related accept`, `iifname "bun0" drop`, `oifname "bun0" drop`, `ip daddr 172.20.1.1 udp dport 53 accept`} {
		if !strings.Contains(rules, v) {
			t.Fatalf("missing %q in %s", v, rules)
		}
	}
	if strings.Contains(rules, "flush ruleset") || strings.Contains(rules, "0.0.0.0/0") {
		t.Fatal("unsafe global changes")
	}
	for _, lan := range []string{"", "bun0", "eth0;drop"} {
		if _, e = FirewallRules(s, c, lan); e == nil {
			t.Fatal("invalid interface accepted", lan)
		}
	}
	c.Gateway = false
	c.GatewaySubnet = ""
	c.GatewayDNS = false
	rules, e = FirewallRules(s, c, "enp3s0")
	if e != nil || strings.Contains(rules, "masquerade") || strings.Contains(rules, "dport 53 accept") || !strings.Contains(rules, `iifname "bun0" drop`) {
		t.Fatal("role removal did not close forwarding", rules, e)
	}
	c.GatewaySubnet = "192.168.50.0/24"
	if _, e = FirewallRules(s, c, "enp3s0"); e == nil {
		t.Fatal("unexpected gateway subnet")
	}
}

func TestMeshLeaseQuarantineAndExpiry(t *testing.T) {
	s := State{ID: "abcdefghijklmnopqrstuv", Interface: "bun0"}
	closed, err := leaseRules(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(closed, "add element") {
		t.Fatal("quarantine allows traffic")
	}
	for _, expected := range []string{
		"type ifname; flags timeout;", "hook input priority -10",
		"hook output priority -10", "hook forward priority -10",
		`iifname "bun0" iifname != @live drop`, `oifname "bun0" oifname != @live drop`,
	} {
		if !strings.Contains(closed, expected) {
			t.Fatalf("missing %q", expected)
		}
	}
	live, err := leaseRules(s, 30*time.Second)
	if err != nil || !strings.Contains(live, `live { "bun0" timeout 30000ms }`) {
		t.Fatal(live, err)
	}
	if _, err = leaseRules(s, -time.Second); err == nil {
		t.Fatal("negative lease accepted")
	}
	s.Interface = "bad;iface"
	if _, err = leaseRules(s, time.Second); err == nil {
		t.Fatal("unsafe interface accepted")
	}
}
