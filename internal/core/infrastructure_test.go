package core

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestInfrastructureIsolation(t *testing.T) {
	s, e := openFixtureNetworks(filepath.Join(t.TempDir(), "state"))
	if e != nil {
		t.Fatal(e)
	}
	i, e := s.NewInvite("home", "admin")
	if e != nil {
		t.Fatal(e)
	}
	j, e := s.Join(i, JoinRequest{Name: "clusterhost", PublicKey: key(7)})
	if e != nil {
		t.Fatal(e)
	}
	h := Infrastructure{Docker: "28.0", DockerReady: true, Prefixes: []string{"172.31.240.0/24"}, Clusters: []ClusterStatus{{Name: "dev", Nodes: 2, Ready: 1}}, Observed: time.Now().Add(time.Hour)}
	if e = s.ReportInfrastructure(j.ID, "bad", h); !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
	bad := h
	bad.Clusters = []ClusterStatus{{Name: "dev", Nodes: 1, Ready: 2}}
	if e = s.ReportInfrastructure(j.ID, j.Token, bad); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	if e = s.ReportInfrastructure(j.ID, j.Token, h); e != nil {
		t.Fatal(e)
	}
	got := s.Infrastructure(j.ID)
	if got.Observed.After(time.Now()) || len(got.Clusters) != 1 {
		t.Fatal(got)
	}
	got.Clusters[0].Name = "changed"
	if s.Infrastructure(j.ID).Clusters[0].Name != "dev" {
		t.Fatal("mutable snapshot")
	}
	if e = s.Revoke(j.ID, "admin"); e != nil {
		t.Fatal(e)
	}
	if !s.Infrastructure(j.ID).Observed.IsZero() {
		t.Fatal("revoked data visible")
	}
}
