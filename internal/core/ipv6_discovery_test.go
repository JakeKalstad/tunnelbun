package core

import (
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestDualStackMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	old := Data{Networks: []Network{{ID: "home", Prefix: "10.203.2.0/24"}}, Nodes: map[string]Node{"old": {ID: "old", IP: "10.203.2.19", Network: "home", PublicKey: key(9), TokenHash: Hash("test")}}, Invites: map[string]Invite{}}
	if e := Save(path, old); e != nil {
		t.Fatal(e)
	}
	s, e := openFixtureNetworks(path)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.Config("old", "test")
	if e != nil || !ValidOverlay6(c.Prefix6) || !netip.MustParsePrefix(c.Prefix6).Contains(netip.MustParseAddr(c.IP6)) || c.IP != "10.203.2.19" {
		t.Fatal(c, e)
	}
	s, e = openFixtureNetworks(path)
	if e != nil {
		t.Fatal(e)
	}
	after, e := s.Config("old", "test")
	if e != nil || after.IP6 != c.IP6 || after.Prefix6 != c.Prefix6 {
		t.Fatal(after, e)
	}
	if e = s.CreateNetwork(Network{ID: "duplicate", Prefix6: c.Prefix6}, "admin"); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	for _, bad := range []string{"fe80::/64", "::/0", "2001:db8::/64", "fd12::1/64", "fd12::/48"} {
		if ValidOverlay6(bad) {
			t.Fatal(bad)
		}
	}
}
func TestDualStackGatewayDiscovery(t *testing.T) {
	s, e := openFixtureNetworks(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	join := func(net string, k byte) JoinResponse {
		inv, e := s.NewInvite(net, "admin")
		if e != nil {
			t.Fatal(e)
		}
		j, e := s.Join(inv, JoinRequest{Name: "node", PublicKey: key(k), Endpoint: "[2001:db8::1]:51820"})
		if e != nil {
			t.Fatal(e)
		}
		return j
	}
	g := join("home", 11)
	n := join("home", 12)
	other := join("p2p", 13)
	if e = s.SetGatewayDual("home", g.ID, "192.168.50.0/24", "fd12:3456:789a:1::/64", "admin", true, true); e != nil {
		t.Fatal(e)
	}
	c, e := s.Config(n.ID, n.Token)
	if e != nil || c.Subnet6 != "fd12:3456:789a:1::/64" || c.DNS6 != c.Peers[0].IP6 || c.IP6 == c.DNS6 {
		t.Fatal(c, e)
	}
	gc, e := s.Config(g.ID, g.Token)
	if e != nil || !gc.Discovery || !gc.Gateway || gc.GatewaySubnet6 != c.Subnet6 {
		t.Fatal(gc, e)
	}
	if e = s.SetGatewayDual("home", g.ID, "192.168.50.0/24", c.Prefix6, "admin", true, true); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	svc := Service{Name: "Living Room", Type: "_googlecast._tcp", Protocol: "mDNS", Address: "192.168.50.21", Host: "tv.local", Port: 8009, TXT: "id=abcd\nfn=Living Room"}
	v6 := svc
	v6.Address = "fd12:3456:789a:1::21"
	report := DiscoveryReport{Services: []Service{svc, v6, svc}}
	if e = s.ReportDiscovery(n.ID, n.Token, report); !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
	bad := svc
	bad.Address = "192.168.99.21"
	if e = s.ReportDiscovery(g.ID, g.Token, DiscoveryReport{Services: []Service{bad}}); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	if e = s.ReportDiscovery(g.ID, g.Token, report); e != nil {
		t.Fatal(e)
	}
	r, e := s.NodeDiscovery(n.ID, n.Token)
	if e != nil || len(r.Services) != 2 {
		t.Fatal(r, e)
	}
	r, e = s.NodeDiscovery(other.ID, other.Token)
	if e != nil || len(r.Services) != 0 {
		t.Fatal(r, e)
	}
	s.mu.Lock()
	x := s.discovery[g.ID]
	x.Observed = time.Now().Add(-DiscoveryTTL - time.Second)
	s.discovery[g.ID] = x
	s.mu.Unlock()
	if len(s.Discovery("home").Services) != 0 {
		t.Fatal("stale report")
	}
	if e = s.ReportDiscovery(g.ID, g.Token, report); e != nil {
		t.Fatal(e)
	}
	if e = s.SetGatewayDual("home", g.ID, "192.168.50.0/24", "fd12:3456:789a:1::/64", "admin", true, false); e != nil {
		t.Fatal(e)
	}
	if !s.Discovery("home").Observed.IsZero() {
		t.Fatal("disabling discovery retained results")
	}
	if e = s.Revoke(n.ID, "admin"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.NodeDiscovery(n.ID, n.Token); !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
}
