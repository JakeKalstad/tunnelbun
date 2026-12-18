package core

import (
	"errors"
	"testing"
)

type directDeviceRepo struct {
	testStateRepository
	direct int
	event  Audit
}

func (r *directDeviceRepo) CommitDeviceRevocation(n Node, gateway bool, a Audit) error {
	r.direct++
	if r.fail != nil {
		return r.fail
	}
	r.event = a
	n.Revoked, n.TokenHash = true, ""
	r.state.Nodes[n.ID] = n
	if gateway {
		delete(r.state.Gateways, n.Network)
	}
	r.state.Audit = append(r.state.Audit, a)
	return nil
}
func TestDirectDeviceRevocationPublication(t *testing.T) {
	r := &directDeviceRepo{}
	s, err := openFixtureRepository("", r)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := s.EnrollAuthorized("home", "alice", JoinRequest{Name: "desk", PublicKey: key(42), Endpoint: "192.0.2.1:51820"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SetGateway("home", dev.ID, "192.168.51.0/24", "admin", true); err != nil {
		t.Fatal(err)
	}
	commits := r.commits
	seq := s.data.Audit[len(s.data.Audit)-1].Sequence
	r.fail = errors.New("injected")
	if err = s.Revoke(dev.ID, "admin"); !errors.Is(err, r.fail) {
		t.Fatal(err)
	}
	if s.data.Nodes[dev.ID].Revoked || s.data.Gateways["home"].NodeID != dev.ID || s.data.Audit[len(s.data.Audit)-1].Sequence != seq {
		t.Fatal("failed write changed memory")
	}
	r.fail = nil
	if err = s.Revoke(dev.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if n := s.data.Nodes[dev.ID]; !n.Revoked || n.TokenHash != "" {
		t.Fatal("credential still active")
	}
	if _, ok := s.data.Gateways["home"]; ok {
		t.Fatal("gateway not removed")
	}
	if r.commits != commits || r.direct != 2 || r.event.Sequence != seq+1 {
		t.Fatal("did not use targeted transaction")
	}
	if _, err = s.Config(dev.ID, dev.Token); !errors.Is(err, ErrDenied) {
		t.Fatal("revoked config accepted")
	}
}
