package dbdrivers

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
