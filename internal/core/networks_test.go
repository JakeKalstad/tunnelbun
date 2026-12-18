package core

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"
)

func TestNetworkLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, e := openFixtureNetworks(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.CreateNetwork(Network{ID: "office", Name: "Office"}, "admin"); e != nil {
		t.Fatal(e)
	}
	n, ok := network(&s.data, "office")
	if !ok || n.Prefix != "10.203.4.0/24" {
		t.Fatal(n)
	}
	for _, bad := range []Network{{ID: "admins"}, {ID: "UPPER"}, {ID: "public", Prefix: "8.8.8.0/24"}, {ID: "bad", Prefix: "172.16.0.1/24"}, {ID: "overlap", Prefix: "10.203.0.0/16"}, {ID: "office"}} {
		if e = s.CreateNetwork(bad, "admin"); e == nil {
			t.Fatal("accepted", bad)
		}
	}
	n.Prefix = "172.20.1.0/27"
	n.Name = "Office VPN"
	n.Description = "Private office"
	if e = s.UpdateNetwork(n, "admin"); e != nil {
		t.Fatal(e)
	}
	inv, e := s.NewInvite(n.ID, "admin")
	if e != nil {
		t.Fatal(e)
	}
	j, e := s.Join(inv, JoinRequest{Name: "desk", PublicKey: key(20), Endpoint: "192.0.2.1:51820"})
	if e != nil {
		t.Fatal(e)
	}
	cfg, e := s.Config(j.ID, j.Token)
	if e != nil || cfg.IP != "172.20.1.1" || cfg.Prefix != n.Prefix {
		t.Fatal(cfg, e)
	}
	n.Name = "Renamed"
	if e = s.UpdateNetwork(n, "admin"); e != nil {
		t.Fatal(e)
	}
	changed := n
	changed.Prefix = "172.20.2.0/24"
	if e = s.UpdateNetwork(changed, "admin"); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if e = s.DeleteNetwork(n.ID, "admin"); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if e = s.SetGateway(n.ID, j.ID, "192.168.60.0/24", "admin", true); e != nil {
		t.Fatal(e)
	}
	if e = s.CreateNetwork(Network{ID: "lan-overlap", Prefix: "192.168.60.0/25"}, "admin"); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if e = s.SetDNSPolicy(n.ID, "admin", DNSPolicy{Block: []string{"ads.example.com"}}); e != nil {
		t.Fatal(e)
	}
	pending, e := s.NewInvite(n.ID, "admin")
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Revoke(j.ID, "admin"); e != nil {
		t.Fatal(e)
	}
	if e = s.DeleteNetwork(n.ID, "admin"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Join(pending, JoinRequest{Name: "stale", PublicKey: key(21)}); !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
	if _, e = s.Config(j.ID, j.Token); !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
	if _, ok = s.Snapshot().DNSPolicies[n.ID]; ok {
		t.Fatal("stale DNS policy")
	}
	for _, id := range []string{"home", "kubernetes", "p2p"} {
		if e = s.DeleteNetwork(id, "admin"); e != nil {
			t.Fatal(e)
		}
	}
	s, e = openFixtureNetworks(path)
	if e != nil {
		t.Fatal(e)
	}
	if len(s.Snapshot().Networks) != 0 {
		t.Fatal("defaults recreated")
	}
	if e = s.CreateNetwork(n, "admin"); !errors.Is(e, ErrConflict) {
		t.Fatal("retired ID reused", e)
	}
	if e = s.CreateNetwork(Network{ID: "new-office"}, "admin"); e != nil {
		t.Fatal(e)
	}
}
func TestConcurrentNetworkAllocation(t *testing.T) {
	s, e := openFixtureNetworks(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	var w sync.WaitGroup
	for _, id := range []string{"alpha", "beta", "gamma"} {
		w.Add(1)
		go func(id string) {
			defer w.Done()
			if e := s.CreateNetwork(Network{ID: id}, "admin"); e != nil {
				t.Error(e)
			}
		}(id)
	}
	w.Wait()
	seen := map[string]bool{}
	for _, n := range s.Snapshot().Networks {
		if seen[n.Prefix] {
			t.Fatal("duplicate prefix")
		}
		seen[n.Prefix] = true
	}
	if len(seen) != 6 {
		t.Fatal(seen)
	}
}

func TestStaticEnrollmentAndGatewayOverlap(t *testing.T) {
	s, e := openFixtureNetworks(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	invite := func(net string) string {
		v, e := s.NewInvite(net, "admin")
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	a, e := s.JoinStatic(invite("home"), JoinRequest{Name: "phone", PublicKey: key(70)})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Config(a.ID, a.Token); e != nil {
		t.Fatal(e)
	}
	n := s.Snapshot().Nodes[a.ID]
	if !n.Static || !n.LastSeen.IsZero() {
		t.Fatal("static contact misreported")
	}
	if _, e = s.JoinStatic(invite("home"), JoinRequest{Name: "PHONE", PublicKey: key(71)}); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if e = s.Revoke(a.ID, "admin"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.JoinStatic(invite("home"), JoinRequest{Name: "phone", PublicKey: key(72)}); e != nil {
		t.Fatal(e)
	}
	g1, e := s.Join(invite("home"), JoinRequest{Name: "gw", PublicKey: key(73), Endpoint: "192.0.2.1:51820"})
	if e != nil {
		t.Fatal(e)
	}
	g2, e := s.Join(invite("p2p"), JoinRequest{Name: "gw2", PublicKey: key(74), Endpoint: "192.0.2.2:51820"})
	if e != nil {
		t.Fatal(e)
	}
	if e = s.SetGateway("home", g1.ID, "192.168.30.0/24", "admin", false); e != nil {
		t.Fatal(e)
	}
	if e = s.SetGateway("p2p", g2.ID, "192.168.30.0/25", "admin", false); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
}
