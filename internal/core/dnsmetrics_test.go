package core

import (
	"encoding/base64"
	"path/filepath"
	"testing"
)

func TestDNSReportsAuthorization(t *testing.T) {
	s, e := openFixtureNetworks(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	key := make([]byte, 32)
	key[0] = 1
	enrol := func(net string) JoinResponse {
		v, e := s.NewInvite(net, "admin")
		if e != nil {
			t.Fatal(e)
		}
		key[0]++
		j, e := s.Join(v, JoinRequest{Name: "gateway", Endpoint: "192.168.1.25:8888", PublicKey: base64.StdEncoding.EncodeToString(key)})
		if e != nil {
			t.Fatal(e)
		}
		return j
	}
	g := enrol("home")
	o := enrol("p2p")
	if e = s.SetGateway("home", g.ID, "", "admin", true); e != nil {
		t.Fatal(e)
	}
	r := DNSReport{Queries: 3, Blocked: 1, Forwarded: 2, Logging: true, Rules: 10}
	if e = s.ReportDNS(o.ID, o.Token, r); e != ErrDenied {
		t.Fatal("non gateway accepted", e)
	}
	if e = s.ReportDNS(g.ID, "wrong", r); e != ErrDenied {
		t.Fatal(e)
	}
	if e = s.ReportDNS(g.ID, g.Token, r); e != nil {
		t.Fatal(e)
	}
	if s.DNSReport("home").Queries != 3 || !s.DNSReport("p2p").Observed.IsZero() {
		t.Fatal("isolation failed")
	}
	if e = s.Revoke(g.ID, "admin"); e != nil {
		t.Fatal(e)
	}
	if !s.DNSReport("home").Observed.IsZero() {
		t.Fatal("revoked report visible")
	}
}
func TestLANRecommendations(t *testing.T) {
	for _, n := range []string{"docker0", "br-a123", "virbr0", "bun0", "wg0", "cni0", "vethabc", "lo"} {
		if RecommendedLANInterface(n) {
			t.Fatal(n)
		}
	}
	for _, n := range []string{"wlp4s0", "enp3s0", "eth0"} {
		if !RecommendedLANInterface(n) {
			t.Fatal(n)
		}
	}
}
