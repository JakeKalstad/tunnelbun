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
