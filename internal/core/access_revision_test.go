package core

import (
	"encoding/base64"
	"path/filepath"
	"testing"
)

func TestVersionedAccessReconciliation(t *testing.T) {
	s, err := openFixtureNetworks(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	n, err := s.EnrollAuthorized("home", "alice", JoinRequest{Name: "test", PublicKey: base64.StdEncoding.EncodeToString(append([]byte{1}, make([]byte, 31)...))}, false)
	if err != nil {
		t.Fatal(err)
	}
	var rev uint64 = 1
	calls := 0
	allowed := true
	check := func(string, string) bool { calls++; return allowed }
	current := func() uint64 { return rev }
	if err = s.ReconcileAccessVersioned(current, check); err != nil {
		t.Fatal(err)
	}
	if err = s.ReconcileAccessVersioned(current, check); err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
	allowed = false
	rev++
	if err = s.ReconcileAccessVersioned(current, check); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Config(n.ID, n.Token); err == nil {
		t.Fatal("revocation was cached")
	}
}
