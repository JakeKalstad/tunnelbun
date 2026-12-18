package core

import (
	"encoding/base64"
	"errors"
	"path/filepath"
	"sync"
	"testing"
)

func key(i byte) string { b := make([]byte, 32); b[0] = i; return base64.StdEncoding.EncodeToString(b) }
func TestIsolationAndRevocation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	s, e := openFixtureNetworks(p)
	if e != nil {
		t.Fatal(e)
	}
	join := func(net string, i byte) JoinResponse {
		t.Helper()
		x, e := s.NewInvite(net, "admin")
		if e != nil {
			t.Fatal(e)
		}
		r, e := s.Join(x, JoinRequest{"node", key(i), ""})
		if e != nil {
			t.Fatal(e)
		}
		if _, e = s.Join(x, JoinRequest{"other", key(i + 10), ""}); !errors.Is(e, ErrDenied) {
			t.Fatal(e)
		}
		return r
	}
	a := join("home", 1)
	b := join("home", 2)
	c := join("p2p", 3)
	m, e := s.Config(a.ID, a.Token)
	if e != nil || len(m.Peers) != 1 || m.Peers[0].ID != b.ID {
		t.Fatalf("%+v %v", m, e)
	}
	if _, e = s.Config(a.ID, c.Token); !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
	if e = s.Revoke(b.ID, "admin"); e != nil {
		t.Fatal(e)
	}
	s, e = openFixtureNetworks(p)
	if e != nil {
		t.Fatal(e)
	}
	m, e = s.Config(a.ID, a.Token)
	if e != nil || len(m.Peers) != 0 {
		t.Fatalf("%+v %v", m, e)
	}
	if _, e = s.Config(b.ID, b.Token); !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
}
func TestConcurrentInvite(t *testing.T) {
	s, e := openFixtureNetworks(filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	x, e := s.NewInvite("home", "admin")
	if e != nil {
		t.Fatal(e)
	}
	var w sync.WaitGroup
	ch := make(chan error, 2)
	for i := byte(1); i <= 2; i++ {
		w.Add(1)
		go func(i byte) { defer w.Done(); _, e := s.Join(x, JoinRequest{"node", key(i), ""}); ch <- e }(i)
	}
	w.Wait()
	close(ch)
	success := 0
	for e := range ch {
		if e == nil {
			success++
		} else if !errors.Is(e, ErrDenied) {
			t.Fatal(e)
		}
	}
	if success != 1 {
		t.Fatal(success)
	}
}
func TestValidation(t *testing.T) {
	if ValidKey("abc\n[Peer]") || ValidEndpoint("1.2.3.4:51820\nPrivateKey = x") || !ValidEndpoint("[2001:db8::1]:51820") || ValidName("x\ny") {
		t.Fatal("invalid validation")
	}
}

func TestGatewayAndIdentityRevocation(t *testing.T) {
	s, e := openFixtureNetworks(filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	join := func(net, owner, endpoint string, k byte) JoinResponse {
		t.Helper()
		x, e := s.NewInvite(net, owner)
		if e != nil {
			t.Fatal(e)
		}
		v, e := s.Join(x, JoinRequest{"node", key(k), endpoint})
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	g := join("home", "admin", "192.0.2.1:51820", 1)
	a := join("home", "alice", "", 2)
	b := join("home", "bob", "", 3)
	foreign := join("p2p", "admin", "192.0.2.2:51820", 4)
	for _, cidr := range []string{"0.0.0.0/0", "10.203.2.0/24", "192.168.1.1/24", "8.8.8.0/24"} {
		if s.SetGateway("home", g.ID, cidr, "admin", true) == nil {
			t.Fatal("accepted unsafe route", cidr)
		}
	}
	if s.SetGateway("home", foreign.ID, "", "admin", true) == nil {
		t.Fatal("accepted foreign gateway")
	}
	if e = s.SetGateway("home", g.ID, "192.168.50.0/24", "admin", true); e != nil {
		t.Fatal(e)
	}
	if e = s.SetDNSPolicy("home", "admin", DNSPolicy{Block: []string{"ads.example.com"}}); e != nil {
		t.Fatal(e)
	}
	c, e := s.Config(a.ID, a.Token)
	if e != nil || !c.ViaGateway || c.Subnet != "192.168.50.0/24" || len(c.Peers) != 1 || c.Peers[0].ID != g.ID || c.DNS != c.Peers[0].IP || len(c.DNSBlock) != 0 {
		t.Fatalf("%+v %v", c, e)
	}
	c, e = s.Config(g.ID, g.Token)
	if e != nil || !c.Gateway || len(c.Peers) != 2 || len(c.DNSBlock) != 1 {
		t.Fatalf("%+v %v", c, e)
	}
	if e = s.ReconcileAccess(func(owner, net string) bool { return owner != "alice" }); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Config(a.ID, a.Token); !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
	c, e = s.Config(g.ID, g.Token)
	if e != nil || len(c.Peers) != 1 || c.Peers[0].ID != b.ID {
		t.Fatalf("%+v %v", c, e)
	}
	if e = s.Revoke(g.ID, "admin"); e != nil {
		t.Fatal(e)
	}
	c, e = s.Config(b.ID, b.Token)
	if e != nil || c.ViaGateway || c.DNS != "" {
		t.Fatalf("%+v %v", c, e)
	}
}
