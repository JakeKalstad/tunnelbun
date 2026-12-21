package core

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestExecutionHostDesiredState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.json")
	s, e := openFixtureNetworks(path)
	if e != nil {
		t.Fatal(e)
	}
	h, token, e := s.RegisterExecutionHost("worker", "admin")
	if e != nil {
		t.Fatal(e)
	}
	other, otherToken, e := s.RegisterExecutionHost("other", "admin")
	if e != nil {
		t.Fatal(e)
	}
	reports := []WorkloadReport{{Name: "inference", State: "inactive", Generation: "0123456789abcdef0123456789abcdef"}}
	if _, e = s.PollExecutionHost(h.ID, otherToken, reports); !errors.Is(e, ErrDenied) {
		t.Fatalf("cross-host credential: %v", e)
	}
	if e = s.SetWorkloadDesired(h.ID, "missing", reports[0].Generation, "running", "admin"); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	if _, e = s.PollExecutionHost(h.ID, token, reports); e != nil {
		t.Fatal(e)
	}
	if e = s.SetWorkloadDesired(h.ID, "inference", reports[0].Generation, "running", "admin"); e != nil {
		t.Fatal(e)
	}
	if e = s.SetWorkloadDesired(h.ID, "inference", reports[0].Generation, "running", "admin"); e != nil {
		t.Fatal(e)
	}
	if e = s.SetWorkloadDesired(other.ID, "inference", reports[0].Generation, "running", "admin"); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	s, e = openFixtureNetworks(path)
	if e != nil {
		t.Fatal(e)
	}
	got, e := s.PollExecutionHost(h.ID, token, reports)
	if e != nil || len(got) != 1 || got[0].Desired != "running" || got[0].Revision != 1 || got[0].State != "inactive" {
		t.Fatalf("%+v %v", got, e)
	}
	reports[0].Generation = "abcdef0123456789abcdef0123456789"
	got, e = s.PollExecutionHost(h.ID, token, reports)
	if e != nil || len(got) != 1 || got[0].Desired != "" {
		t.Fatalf("stale desired state reused: %+v %v", got, e)
	}
	if e = s.SetWorkloadDesired(h.ID, "inference", "0123456789abcdef0123456789abcdef", "running", "admin"); !errors.Is(e, ErrInvalid) {
		t.Fatal("stale form accepted", e)
	}
	if s.Snapshot().ExecutionHosts[h.ID].TokenHash != "" {
		t.Fatal("credential hash leaked")
	}
	if e = s.RevokeExecutionHost(h.ID, "admin"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.PollExecutionHost(h.ID, token, reports); !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
}

func TestZDRHostEvidenceIsTransient(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.json")
	s, err := openFixtureNetworks(path)
	if err != nil {
		t.Fatal(err)
	}
	h, token, err := s.RegisterExecutionHost("worker", "admin")
	if err != nil {
		t.Fatal(err)
	}
	report := WorkloadReport{Name: "model", Generation: "0123456789abcdef0123456789abcdef", State: "active", Runtime: "vllm", Retention: "zdr", ZDRControls: "verified"}
	got, err := s.PollExecutionHost(h.ID, token, []WorkloadReport{report})
	if err != nil || len(got) != 1 || got[0].ZDRControls != "verified" {
		t.Fatalf("evidence not relayed: %+v %v", got, err)
	}
	reopened, err := openFixtureNetworks(path)
	if err != nil {
		t.Fatal(err)
	}
	w := reopened.Snapshot().ExecutionHosts[h.ID].Workloads["model"]
	if w.ZDRControls != "" || w.Retention != "" || w.State != "unknown" {
		t.Fatalf("host evidence persisted: %+v", w)
	}
	report.State = "inactive"
	if _, err = s.PollExecutionHost(h.ID, token, []WorkloadReport{report}); !errors.Is(err, ErrInvalid) {
		t.Fatal("inactive workload verified", err)
	}
	report.State, report.Retention = "active", "standard"
	if _, err = s.PollExecutionHost(h.ID, token, []WorkloadReport{report}); !errors.Is(err, ErrInvalid) {
		t.Fatal("standard workload verified", err)
	}
}

func TestStopStaleGenerationAndRevoke(t *testing.T) {
	s, err := openFixtureNetworks(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	h, token, err := s.RegisterExecutionHost("worker", "admin")
	if err != nil {
		t.Fatal(err)
	}
	report := WorkloadReport{Name: "inference", Generation: "0123456789abcdef0123456789abcdef", State: "active"}
	if _, err = s.PollExecutionHost(h.ID, token, []WorkloadReport{report}); err != nil {
		t.Fatal(err)
	}
	delete(s.hostObservations, h.ID)
	if err = s.SetWorkloadDesired(h.ID, report.Name, report.Generation, "running", "admin"); err == nil {
		t.Fatal("stale start accepted")
	}
	if err = s.SetWorkloadDesired(h.ID, report.Name, report.Generation, "stopped", "admin"); err != nil {
		t.Fatal(err)
	}
	if err = s.RevokeExecutionHost(h.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.PollExecutionHost(h.ID, token, []WorkloadReport{report}); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	w := s.Snapshot().ExecutionHosts[h.ID].Workloads[report.Name]
	if w.Desired != "stopped" || w.State != "unknown" {
		t.Fatal(w)
	}
}
