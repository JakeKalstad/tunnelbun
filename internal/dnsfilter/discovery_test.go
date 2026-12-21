package dnsfilter

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"tunnelbun/internal/core"
)

func TestDiscoveryHosts(t *testing.T) {
	now := time.Now()
	g := core.Gateway{Discovery: true, Subnet: "192.168.55.0/24", Subnet6: "fd12:3456::/64"}
	svc := func(host, addr string) core.Service {
		return core.Service{Name: "Device", Type: "_http._tcp", Host: host, Address: addr, Protocol: "mDNS", Port: 80}
	}
	r := core.DiscoveryReport{Observed: now, Services: []core.Service{
		svc("TV.local.", "192.168.55.5"), svc("tv.local", "fd12:3456::5"),
		svc("bad.local,server=8.8.8.8", "192.168.55.6"),
		svc("outside.local", "192.168.66.8"),
		svc("link.local", "fe80::1"),
		svc("tunnelbun.local", "192.168.55.99"),
		svc("conflict.local", "192.168.55.10"), svc("conflict.local", "192.168.55.11"),
	}}
	hosts := DiscoveryHosts(r, g, "tunnelbun.local", now)
	if len(hosts) != 1 || hosts[0].Name != "tv.local" || hosts[0].Alias != "tv.home.arpa" || len(hosts[0].Addresses) != 2 {
		t.Fatalf("%+v", hosts)
	}
	var b bytes.Buffer
	if err := RenderDiscoveryHosts(&b, hosts); err != nil || !strings.Contains(b.String(), "host-record=tv.local,tv.home.arpa,192.168.55.5,fd12:3456::5,30") {
		t.Fatal(b.String(), err)
	}
	if got := DiscoveryHosts(r, g, "", now.Add(4*time.Minute)); len(got) != 0 {
		t.Fatal("stale discovery published")
	}
	g.Discovery = false
	if got := DiscoveryHosts(r, g, "", now); len(got) != 0 {
		t.Fatal("disabled discovery published")
	}
}
