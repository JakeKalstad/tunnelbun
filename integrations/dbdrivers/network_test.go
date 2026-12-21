package dbdrivers

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tunnelbun/internal/core"
	"tunnelbun/internal/relational"
)

func TestSQLiteNetworkRoundTrip(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, relational.SQLite, filepath.Join(t.TempDir(), "network.db")+"?_foreign_keys=on")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = relational.Initialize(ctx, db, relational.SQLite); err != nil {
		t.Fatal(err)
	}
	r, err := relational.NewNetworkRepository(db, relational.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.Load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fresh load: %v", err)
	}
	s, err := core.OpenRepository("", r)
	if err != nil {
		t.Fatal(err)
	}
	before, err := r.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(before.Networks) != 0 {
		t.Fatal("fresh installations must not create default networks")
	}
	if err = s.CreateNetwork(core.Network{ID: "test-network", Name: "Explicit test network"}, "admin"); err != nil {
		t.Fatal(err)
	}
	after, err := r.Load()
	if err != nil || len(after.Networks) != 1 || after.Networks[0].ID != "test-network" {
		t.Fatalf("explicit network did not round trip: %v", err)
	}
	h, token, err := s.RegisterExecutionHost("test-host", "admin")
	if err != nil {
		t.Fatal(err)
	}
	report := core.WorkloadReport{Name: "inference", Generation: "0123456789abcdef0123456789abcdef", State: "active", Runtime: "vllm"}
	if _, err = s.PollExecutionHost(h.ID, token, []core.WorkloadReport{report}); err != nil {
		t.Fatal(err)
	}
	if err = s.SetWorkloadDesired(h.ID, report.Name, report.Generation, "running", "admin"); err != nil {
		t.Fatal(err)
	}
	loaded, err := r.Load()
	if err != nil {
		t.Fatal(err)
	}
	w := loaded.ExecutionHosts[h.ID].Workloads[report.Name]
	if w.Desired != "running" || w.Revision != 1 || w.State != "unknown" || w.Observed != (time.Time{}) {
		t.Fatalf("invalid restored workload: %+v", w)
	}
	if _, err = core.OpenRepository("", r); err != nil {
		t.Fatal(err)
	}
}

func TestSQLiteProvisionPairAndPlanRoundTrip(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, relational.SQLite, filepath.Join(t.TempDir(), "provision.db")+"?_foreign_keys=on")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = relational.Initialize(ctx, db, relational.SQLite); err != nil {
		t.Fatal(err)
	}
	r, err := relational.NewNetworkRepository(db, relational.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate the prior schema: the additive upgrade creates the missing tables.
	if _, err = db.Exec("DROP TABLE ai_launch_plans; DROP TABLE cluster_setup_jobs"); err != nil {
		t.Fatal(err)
	}
	if err = r.EnsureAIWorkspaceSchema(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := core.OpenRepository("", r)
	if err != nil {
		t.Fatal(err)
	}
	h, legacy, err := s.RegisterPairableCluster("kube-local", "admin")
	if err != nil {
		t.Fatal(err)
	}
	s, err = core.OpenRepository("", r)
	if err != nil || !s.ClusterPairPending(h.ID) {
		t.Fatal("pending pairing did not survive", err)
	}
	token, _ := core.Secret()
	if err = s.ApproveClusterPair(h.ID, core.Hash(token), "admin"); err != nil {
		t.Fatal(err)
	}
	if s.ActivateLegacyCluster(h.ID, legacy) {
		t.Fatal("legacy token survived pairing")
	}
	if err = s.RecordClusterSetup(h.ID, token, core.ClusterSetupRecord{Phase: "service", Status: "complete"}); err != nil {
		t.Fatal(err)
	}
	p := core.AIPlan{Namespace: "ai-test", Model: "Qwen/Qwen3", Revision: strings.Repeat("a", 40), VLLM: "vllm/vllm@sha256:" + strings.Repeat("a", 64), Pipkin: "ghcr.io/pipkin@sha256:" + strings.Repeat("b", 64), PVC: "models", Retention: "zdr", Binding: core.Hash("binding"), MemoryMiB: 8192, ContextTokens: 4096, StorageGiB: 20}
	if err = s.SaveAIPlan(h.ID, "admin", p); err != nil {
		t.Fatal(err)
	}
	s, err = core.OpenRepository("", r)
	if err != nil {
		t.Fatal(err)
	}
	restored := s.Snapshot().ExecutionHosts[h.ID]
	if !s.ClusterConnectorAuthorized(h.ID, token) || restored.ClusterSetup.Status != "complete" || restored.AIPlans[p.Namespace] != p || len(restored.AIWorkspaces) != 1 {
		t.Fatal("provisioning state lost on restart")
	}
	if err = s.RevokeExecutionHost(h.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	s, err = core.OpenRepository("", r)
	if err != nil {
		t.Fatal(err)
	}
	restored = s.Snapshot().ExecutionHosts[h.ID]
	if s.ClusterConnectorAuthorized(h.ID, token) || restored.ClusterSetup.Valid() || len(restored.AIPlans) != 0 {
		t.Fatal("revocation did not clear setup and plan")
	}
}
