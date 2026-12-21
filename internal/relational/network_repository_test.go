package relational

import (
	"database/sql"
	"reflect"
	"strings"
	"testing"
	"time"

	"tunnelbun/internal/core"
)

func networkSample() core.Data {
	return core.Data{
		Networks:       []core.Network{{ID: "home", Name: "Home", Prefix: "10.1.0.0/24", Prefix6: "fd00::/64"}},
		Nodes:          map[string]core.Node{"n": {ID: "n", Network: "home", IP: "10.1.0.2", PublicKey: "key", Revoked: true}},
		ExecutionHosts: map[string]core.ExecutionHost{"h": {ID: "h", Name: "Host", TokenHash: "hash", Workloads: map[string]core.Workload{"w": {WorkloadReport: core.WorkloadReport{Name: "w", Generation: "g", State: "unknown"}}}}},
	}
}
func TestNetworkRepositoryObservationDoesNotWrite(t *testing.T) {
	m := &txMock{}
	db := sql.OpenDB(txConnector{m})
	defer db.Close()
	r, _ := NewNetworkRepository(db, Postgres)
	prev, next := networkSample(), networkSample()
	h := next.ExecutionHosts["h"]
	h.Seen = time.Now()
	w := h.Workloads["w"]
	w.State = "active"
	w.Runtime = "vllm"
	w.Observed = time.Now()
	w.GPUStats.UsedMiB = 100
	h.Workloads["w"] = w
	next.ExecutionHosts["h"] = h
	n := next.Nodes["n"]
	n.LastSeen = time.Now()
	next.Nodes["n"] = n
	if err := r.Commit(prev, next); err != nil {
		t.Fatal(err)
	}
	want := []string{"begin", "UPDATE network_repository_state SET id=1 WHERE id=1", "commit"}
	if !reflect.DeepEqual(want, m.events) {
		t.Fatal(m.events)
	}
}
func TestNetworkRepositoryDesiredStateAndAudit(t *testing.T) {
	m := &txMock{}
	db := sql.OpenDB(txConnector{m})
	defer db.Close()
	r, _ := NewNetworkRepository(db, Postgres)
	prev, next := networkSample(), networkSample()
	h := next.ExecutionHosts["h"]
	w := h.Workloads["w"]
	w.Desired = "running"
	w.Revision = 1
	h.Workloads["w"] = w
	next.ExecutionHosts["h"] = h
	next.Audit = []core.Audit{{Sequence: 1, Action: "workload.running"}}
	if err := r.Commit(prev, next); err != nil {
		t.Fatal(err)
	}
	if len(m.events) != 6 || !strings.HasPrefix(m.events[2], "UPDATE execution_workloads SET") || !strings.HasPrefix(m.events[4], "INSERT INTO audit_events") {
		t.Fatal(m.events)
	}
}
func TestNetworkRepositoryRetirementOrder(t *testing.T) {
	m := &txMock{}
	db := sql.OpenDB(txConnector{m})
	defer db.Close()
	r, _ := NewNetworkRepository(db, Postgres)
	prev, next := networkSample(), networkSample()
	next.Networks = nil
	next.RetiredNetworks = map[string]bool{"home": true}
	if err := r.Commit(prev, next); err != nil {
		t.Fatal(err)
	}
	want := []string{"begin", "UPDATE network_repository_state SET id=1 WHERE id=1", "DELETE FROM devices WHERE id=$1", "DELETE FROM networks WHERE id=$1", "INSERT INTO retired_networks(id) VALUES($1)", "INSERT INTO retired_devices(id,network_id,name,public_key,endpoint,ip,owner,created,static) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)", "commit"}
	if !reflect.DeepEqual(want, m.events) {
		t.Fatal(m.events)
	}
}
func TestNetworkRepositoryRejectsAuditGap(t *testing.T) {
	m := &txMock{}
	db := sql.OpenDB(txConnector{m})
	defer db.Close()
	r, _ := NewNetworkRepository(db, Postgres)
	prev, next := networkSample(), networkSample()
	next.Audit = []core.Audit{{Sequence: 2}}
	if err := r.Commit(prev, next); err == nil {
		t.Fatal("accepted gap")
	}
	if m.events[len(m.events)-1] != "rollback" {
		t.Fatal(m.events)
	}
}

func TestAIWorkspaceTrackingRows(t *testing.T) {
	m := &txMock{}
	db := sql.OpenDB(txConnector{m})
	defer db.Close()
	r, _ := NewNetworkRepository(db, Postgres)
	prev, next := networkSample(), networkSample()
	h := next.ExecutionHosts["h"]
	h.AIWorkspaces = []string{"ai-test"}
	next.ExecutionHosts["h"] = h
	if err := r.Commit(prev, next); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(m.events, "\n"), "INSERT INTO ai_workspace_watches") {
		t.Fatal(m.events)
	}
	m.events = nil
	if err := r.Commit(next, prev); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(m.events, "\n"), "DELETE FROM ai_workspace_watches") {
		t.Fatal(m.events)
	}
}

func TestClusterSetupCheckpointRows(t *testing.T) {
	m := &txMock{}
	db := sql.OpenDB(txConnector{m})
	defer db.Close()
	r, _ := NewNetworkRepository(db, Postgres)
	prev, next := networkSample(), networkSample()
	h := next.ExecutionHosts["h"]
	h.ClusterSetup = core.ClusterSetupRecord{Phase: "namespace", Status: "running", At: time.Now()}
	next.ExecutionHosts["h"] = h
	if err := r.Commit(prev, next); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(m.events, "\n"), "INSERT INTO cluster_setup_jobs") {
		t.Fatal(m.events)
	}
	m.events = nil
	if err := r.Commit(next, prev); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(m.events, "\n"), "DELETE FROM cluster_setup_jobs") {
		t.Fatal(m.events)
	}
}

func TestAIPlanRows(t *testing.T) {
	m := &txMock{}
	db := sql.OpenDB(txConnector{m})
	defer db.Close()
	r, _ := NewNetworkRepository(db, Postgres)
	prev, next := networkSample(), networkSample()
	h := next.ExecutionHosts["h"]
	p := core.AIPlan{Namespace: "ai-test", Model: "Qwen/Qwen3", Revision: strings.Repeat("a", 40), VLLM: "vllm/vllm@sha256:" + strings.Repeat("a", 64), Pipkin: "ghcr.io/pipkin@sha256:" + strings.Repeat("b", 64), PVC: "models", Retention: "zdr", Binding: core.Hash("binding"), MemoryMiB: 8192, ContextTokens: 4096, StorageGiB: 20}
	h.AIWorkspaces = []string{p.Namespace}
	h.AIPlans = map[string]core.AIPlan{p.Namespace: p}
	next.ExecutionHosts["h"] = h
	if err := r.Commit(prev, next); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(m.events, "\n"), "INSERT INTO ai_launch_plans") {
		t.Fatal(m.events)
	}
	m.events = nil
	if err := r.Commit(next, prev); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(m.events, "\n"), "DELETE FROM ai_launch_plans") {
		t.Fatal(m.events)
	}
}
