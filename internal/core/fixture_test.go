package core

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func fixtureData() Data {
	return Data{
		Networks: []Network{
			{ID: "kubernetes", Name: "Kubernetes", Prefix: "10.203.1.0/24", Prefix6: "fd01::/64"},
			{ID: "home", Name: "Home", Prefix: "10.203.2.0/24", Prefix6: "fd02::/64"},
			{ID: "p2p", Name: "P2P", Prefix: "10.203.3.0/24", Prefix6: "fd03::/64"},
		},
		Nodes: map[string]Node{}, Invites: map[string]Invite{},
	}
}

func openFixtureNetworks(path string) (*Store, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if err := Save(path, fixtureData()); err != nil {
			return nil, err
		}
	}
	return Open(path)
}

func openFixtureRepository(path string, r StateRepository[Data]) (*Store, error) {
	if _, err := r.Load(); errors.Is(err, os.ErrNotExist) {
		if err := r.Initialize(fixtureData()); err != nil {
			return nil, err
		}
	}
	return OpenRepository(path, r)
}

func TestFreshInstallationHasNoNetworks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Snapshot().Networks) != 0 {
		t.Fatal("unexpected example networks")
	}
	s, err = Open(path)
	if err != nil || len(s.Snapshot().Networks) != 0 {
		t.Fatal("empty state did not survive restart", err)
	}
	r := &testStateRepository{}
	s, err = OpenRepository("", r)
	if err != nil || len(s.Snapshot().Networks) != 0 || !r.initialized {
		t.Fatal("fresh typed repository must be initialized without networks", err)
	}
}
