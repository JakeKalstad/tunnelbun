package core

import (
	"path/filepath"
	"testing"
)

func TestPairAndSetupSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.json")
	s, err := openFixtureNetworks(path)
	if err != nil {
		t.Fatal(err)
	}
	h, old, err := s.RegisterPairableCluster("kube-test", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if !s.ClusterPairPending(h.ID) || s.ClusterConnectorAuthorized(h.ID, old) {
		t.Fatal("pending registration was authorized")
	}
	candidate, _ := Secret()
	if err := s.ApproveClusterPair(h.ID, Hash(candidate), "admin"); err != nil {
		t.Fatal(err)
	}
	if s.ActivateLegacyCluster(h.ID, old) || s.ApproveClusterPair(h.ID, Hash(old), "admin") == nil {
		t.Fatal("pairing could be replaced")
	}
	if err := s.RecordClusterSetup(h.ID, candidate, ClusterSetupRecord{Phase: "namespace", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	s, err = openFixtureNetworks(path)
	if err != nil {
		t.Fatal(err)
	}
	if !s.ClusterConnectorAuthorized(h.ID, candidate) || s.ClusterPairPending(h.ID) || s.Snapshot().ExecutionHosts[h.ID].ClusterSetup.Phase != "namespace" {
		t.Fatal("did not restore")
	}
	if err := s.RevokeExecutionHost(h.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if s.ClusterConnectorAuthorized(h.ID, candidate) || s.Snapshot().ExecutionHosts[h.ID].ClusterSetup.Valid() {
		t.Fatal("revoked identity retained setup")
	}
}

func TestLegacyConsumesPairing(t *testing.T) {
	s, err := openFixtureNetworks(filepath.Join(t.TempDir(), "registry.json"))
	if err != nil {
		t.Fatal(err)
	}
	h, token, err := s.RegisterPairableCluster("kube-test", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if s.ActivateLegacyCluster(h.ID, "wrong") || !s.ClusterPairPending(h.ID) {
		t.Fatal("wrong token changed pending registration")
	}
	if !s.ActivateLegacyCluster(h.ID, token) || s.ClusterPairPending(h.ID) {
		t.Fatal("legacy setup did not consume")
	}
	if s.ApproveClusterPair(h.ID, Hash(token), "admin") == nil {
		t.Fatal("replayed pairing")
	}
}
