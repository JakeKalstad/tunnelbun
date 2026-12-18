package core

import (
	"errors"
	"path/filepath"
	"testing"
)

type countingRegistry struct {
	Registry
	writes int
	reject bool
}

func (r *countingRegistry) Save(v any) error {
	r.writes++
	if r.reject {
		return errors.New("injected persistence failure")
	}
	return r.Registry.Save(v)
}

func TestVolatileObservationsAvoidWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.json")
	r := &countingRegistry{Registry: FileRegistry(path)}
	s, err := OpenRegistry(path, r)
	if err != nil {
		t.Fatal(err)
	}
	h, token, err := s.RegisterExecutionHost("worker", "admin")
	if err != nil {
		t.Fatal(err)
	}
	report := WorkloadReport{Name: "inference", Generation: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", State: "inactive"}
	if _, err = s.PollExecutionHost(h.ID, token, []WorkloadReport{report}); err != nil {
		t.Fatal(err)
	}
	if err = s.SetWorkloadDesired(h.ID, report.Name, report.Generation, "running", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateNetwork(Network{ID: "home", Name: "Home"}, "admin"); err != nil {
		t.Fatal(err)
	}
	invite, err := s.NewInvite("home", "admin")
	if err != nil {
		t.Fatal(err)
	}
	node, err := s.Join(invite, JoinRequest{"node", key(1), ""})
	if err != nil {
		t.Fatal(err)
	}
	before := r.writes
	for i := 0; i < 100; i++ {
		report.State = "active"
		got, err := s.PollExecutionHost(h.ID, token, []WorkloadReport{report})
		if err != nil || len(got) != 1 || got[0].Desired != "running" {
			t.Fatalf("%+v %v", got, err)
		}
		if _, err = s.Config(node.ID, node.Token); err != nil {
			t.Fatal(err)
		}
	}
	if r.writes != before {
		t.Fatalf("heartbeat writes: %d", r.writes-before)
	}
	if _, err = s.PollExecutionHost(h.ID, token, nil); err != nil {
		t.Fatal(err)
	}
	got := s.Snapshot().ExecutionHosts[h.ID].Workloads[report.Name]
	if got.Desired != "running" || got.State != "unknown" || !got.Observed.IsZero() {
		t.Fatalf("partial report: %+v", got)
	}
	if err = s.SetWorkloadDesired(h.ID, report.Name, report.Generation, "stopped", "admin"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("stale observation accepted: %v", err)
	}
	restarted, err := OpenRegistry(path, r)
	if err != nil {
		t.Fatal(err)
	}
	snap := restarted.Snapshot()
	got = snap.ExecutionHosts[h.ID].Workloads[report.Name]
	if got.Desired != "running" || got.Revision != 1 || !got.Observed.IsZero() || !snap.Nodes[node.ID].LastSeen.IsZero() {
		t.Fatalf("restart: %+v", got)
	}
	r.reject = true
	replacement := report
	replacement.Generation = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if _, err = restarted.PollExecutionHost(h.ID, token, []WorkloadReport{replacement}); err == nil {
		t.Fatal("expected persistence failure")
	}
	if got = restarted.Snapshot().ExecutionHosts[h.ID].Workloads[report.Name]; got.Generation != report.Generation || got.Desired != "running" {
		t.Fatalf("failed commit changed state: %+v", got)
	}
	r.reject = false
	if _, err = restarted.PollExecutionHostInventory(h.ID, token, nil, true); err != nil {
		t.Fatal(err)
	}
	if len(restarted.Snapshot().ExecutionHosts[h.ID].Workloads) != 0 {
		t.Fatal("complete inventory did not remove workload")
	}
}
