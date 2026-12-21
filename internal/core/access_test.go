package core

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestRestrictedAccessLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	s, e := openFixtureNetworks(path)
	if e != nil {
		t.Fatal(e)
	}
	join := func(net, name string, i byte, static bool) JoinResponse {
		j, e := s.EnrollAuthorized(net, "admin", JoinRequest{Name: name, PublicKey: key(i), Endpoint: map[bool]string{false: "192.168.1.2:51820"}[static]}, static)
		if e != nil {
			t.Fatal(e)
		}
		return j
	}
	gateway := join("home", "gateway", 1, false)
	if e = s.SetGateway("home", gateway.ID, "", "admin", true); e != nil {
		t.Fatal(e)
	}
	p := AccessPolicy{Restricted: true}
	if e = s.SetAccessPolicy("home", "admin", p); !errors.Is(e, ErrConflict) {
		t.Fatal("unverified gateway allowed", e)
	}
	cfg, e := s.Config(gateway.ID, gateway.Token)
	if e != nil {
		t.Fatal(e)
	}
	h := Health{AccessPolicyVersion: 1, Revision: cfg.GatewayRevision, Firewall: true, Tunnel: true}
	if e = s.ReportHealth(gateway.ID, gateway.Token, h); e != nil {
		t.Fatal(e)
	}
	if e = s.SetAccessPolicy("home", "admin", p); e != nil {
		t.Fatal(e)
	}
	a, b, foreign := join("home", "agent", 2, true), join("home", "inference", 3, true), join("p2p", "foreign", 4, true)
	r := AccessRule{Source: a.ID, Destination: b.ID, Protocol: "tcp", Port: 8000}
	p.Rules = []AccessRule{r, {Source: a.ID, Destination: foreign.ID, Protocol: "tcp", Port: 8000}}
	if e = s.SetAccessPolicy("home", "admin", p); !errors.Is(e, ErrInvalid) {
		t.Fatal("cross-network grant allowed", e)
	}
	p.Rules = []AccessRule{r}
	if e = s.SetAccessPolicy("home", "admin", p); e != nil {
		t.Fatal(e)
	}
	cfg2, e := s.Config(gateway.ID, gateway.Token)
	if e != nil || !cfg2.AccessRestricted || len(cfg2.AccessRules) != 1 || cfg2.GatewayRevision == cfg.GatewayRevision {
		t.Fatal(cfg2, e)
	}
	if cfg2.AccessRules[0].Source6 == "" || cfg2.AccessRules[0].Port != 8000 {
		t.Fatal(cfg2.AccessRules)
	}
	c, e := s.Config(a.ID, a.Token)
	if e != nil || !c.ViaGateway || len(c.Peers) != 1 || c.Peers[0].ID != gateway.ID || len(c.AccessRules) != 0 {
		t.Fatal(c, e)
	}
	snap := s.Snapshot()
	snap.AccessPolicies["home"].Rules[0].Port = 22
	if s.Snapshot().AccessPolicies["home"].Rules[0].Port != 8000 {
		t.Fatal("mutable policy snapshot")
	}
	if e = s.SetGateway("home", gateway.ID, "192.168.1.0/24", "admin", true); !errors.Is(e, ErrConflict) {
		t.Fatal("LAN allowed", e)
	}
	if e = s.SetGateway("home", "", "", "admin", false); !errors.Is(e, ErrConflict) {
		t.Fatal("fallback allowed", e)
	}
	if e = s.Revoke(b.ID, "admin"); e != nil {
		t.Fatal(e)
	}
	c, e = s.Config(gateway.ID, gateway.Token)
	if e != nil || len(c.AccessRules) != 0 || c.GatewayRevision == cfg2.GatewayRevision {
		t.Fatal(c, e)
	}
	if e = s.Revoke(gateway.ID, "admin"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Config(a.ID, a.Token); !errors.Is(e, ErrDenied) {
		t.Fatal("direct fallback after revocation", e)
	}
	// A lost gateway must not prevent removing the old permission.
	if e = s.ChangeAccessRule("home", "admin", r, false); e != nil {
		t.Fatal("remove while gateway unavailable", e)
	}
	if e = s.ChangeAccessRule("home", "admin", r, true); e == nil {
		t.Fatal("grant with lost gateway")
	}
	reopened, e := openFixtureNetworks(path)
	if e != nil || !reopened.Snapshot().AccessPolicies["home"].Restricted || len(reopened.Snapshot().AccessPolicies["home"].Rules) != 0 {
		t.Fatal(e)
	}
	if _, e = reopened.Config(a.ID, a.Token); !errors.Is(e, ErrDenied) {
		t.Fatal("direct fallback after reload", e)
	}
}

func TestRestrictedAccessRequiresFreshNetwork(t *testing.T) {
	s, e := openFixtureNetworks(filepath.Join(t.TempDir(), "state"))
	if e != nil {
		t.Fatal(e)
	}
	g, e := s.EnrollAuthorized("home", "admin", JoinRequest{Name: "gateway", PublicKey: key(1), Endpoint: "192.168.1.2:51820"}, false)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.SetGateway("home", g.ID, "", "admin", false); e != nil {
		t.Fatal(e)
	}
	if _, e = s.EnrollAuthorized("home", "admin", JoinRequest{Name: "old", PublicKey: key(2)}, true); e != nil {
		t.Fatal(e)
	}
	cfg, e := s.Config(g.ID, g.Token)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.ReportHealth(g.ID, g.Token, Health{AccessPolicyVersion: 1, Revision: cfg.GatewayRevision, Tunnel: true, Firewall: true}); e != nil {
		t.Fatal(e)
	}
	if e = s.SetAccessPolicy("home", "admin", AccessPolicy{Restricted: true}); !errors.Is(e, ErrConflict) {
		t.Fatal("conversion of populated network", e)
	}
}

func TestStaticEnrollmentRetry(t *testing.T) {
	s, e := openFixtureNetworks(filepath.Join(t.TempDir(), "state"))
	if e != nil {
		t.Fatal(e)
	}
	r := JoinRequest{Name: "agent", PublicKey: key(5)}
	j, e := s.EnrollAuthorized("home", "alice", r, true)
	if e != nil {
		t.Fatal(e)
	}
	id, c, ok, e := s.ExistingStaticEnrollment("home", "alice", r)
	if e != nil || !ok || id != j.ID || c.IP == "" {
		t.Fatal(id, c, ok, e)
	}
	for _, x := range []struct {
		net, owner string
		r          JoinRequest
	}{{"p2p", "alice", r}, {"home", "bob", r}, {"home", "alice", JoinRequest{Name: "different", PublicKey: r.PublicKey}}} {
		if _, _, ok, e = s.ExistingStaticEnrollment(x.net, x.owner, x.r); ok || !errors.Is(e, ErrConflict) {
			t.Fatal("unsafe retry", ok, e)
		}
	}
	k := AutomationKey{Owner: "alice", Network: "home", ID: "key", Scope: "devices", IdentityVersion: 1}
	if e = s.RevokeAutomationDevice(k, j.ID); e != nil {
		t.Fatal(e)
	}
	if e = s.RevokeAutomationDevice(k, j.ID); e != nil {
		t.Fatal("repeat revoke", e)
	}
	if _, _, ok, e = s.ExistingStaticEnrollment("home", "alice", r); ok || !errors.Is(e, ErrConflict) {
		t.Fatal("revived revoked device", e)
	}
}
