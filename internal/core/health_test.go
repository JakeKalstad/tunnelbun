package core

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestHealthCredentialsAndRevision(t *testing.T) {
	s, e := openFixtureNetworks(filepath.Join(t.TempDir(), "state"))
	if e != nil {
		t.Fatal(e)
	}
	inv, e := s.NewInvite("home", "admin")
	if e != nil {
		t.Fatal(e)
	}
	j, e := s.Join(inv, JoinRequest{Name: "gateway", PublicKey: key(9)})
	if e != nil {
		t.Fatal(e)
	}
	if e = s.SetEndpoint("p2p", j.ID, "192.168.1.2:51820", "admin"); !errors.Is(e, ErrInvalid) {
		t.Fatal("cross network endpoint change", e)
	}
	for _, ep := range []string{"127.0.0.1:51820", "[fe80::1]:51820", "255.255.255.255:51820", "[::ffff:192.168.1.2]:51820"} {
		if e = s.SetEndpoint("home", j.ID, ep, "admin"); !errors.Is(e, ErrInvalid) {
			t.Fatal("invalid endpoint accepted", ep, e)
		}
	}
	if e = s.SetEndpoint("home", j.ID, "192.168.1.2:51820", "admin"); e != nil {
		t.Fatal(e)
	}
	if e = s.SetGateway("home", j.ID, "192.168.1.0/24", "admin", false); e != nil {
		t.Fatal(e)
	}
	c, e := s.Config(j.ID, j.Token)
	if e != nil || c.GatewayRevision == "" {
		t.Fatal(c, e)
	}
	h := Health{Revision: c.GatewayRevision, Tunnel: true, ListenPort: 51820, LAN: []LANHint{{Interface: "eth0", Prefix: "192.168.1.0/24", Address: "192.168.1.2"}}, Observed: time.Now().Add(24 * time.Hour)}
	if e = s.ReportHealth(j.ID, "wrong", h); !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
	bad := h
	bad.Revision = "stale"
	if e = s.ReportHealth(j.ID, j.Token, bad); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	bad = h
	bad.LAN = []LANHint{{Interface: "eth0", Prefix: "192.168.1.0/24", Address: "192.168.2.2"}}
	if e = s.ReportHealth(j.ID, j.Token, bad); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	if e = s.ReportHealth(j.ID, j.Token, h); e != nil {
		t.Fatal(e)
	}
	got := s.Health(j.ID)
	if !got.Tunnel || time.Since(got.Observed) > time.Minute {
		t.Fatal(got)
	}
	got.LAN[0].Prefix = "bad"
	if s.Health(j.ID).LAN[0].Prefix == "bad" {
		t.Fatal("mutable health snapshot")
	}
	s.mu.Lock()
	h = s.health[j.ID]
	h.Observed = time.Now().Add(-HealthTTL - time.Second)
	s.health[j.ID] = h
	s.mu.Unlock()
	if !s.Health(j.ID).Observed.IsZero() {
		t.Fatal("stale report accepted")
	}
	if e = s.Revoke(j.ID, "admin"); e != nil {
		t.Fatal(e)
	}
	if e = s.ReportHealth(j.ID, j.Token, h); !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
	if GatewayEligible(s.Snapshot(), "home") {
		t.Fatal("revoked gateway eligible")
	}
}
func TestRejectOverlappingStoredNetworks(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state")
	d := Data{Networks: []Network{{ID: "one", Prefix: "10.0.0.0/24"}, {ID: "two", Prefix: "10.0.0.0/24"}}, Nodes: map[string]Node{}, Invites: map[string]Invite{}}
	if e := Save(p, d); e != nil {
		t.Fatal(e)
	}
	if _, e := openFixtureNetworks(p); e == nil {
		t.Fatal("invalid state loaded")
	}
}
