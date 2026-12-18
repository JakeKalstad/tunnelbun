package core

import (
	"errors"
	"fmt"
	"os"
	"testing"
)

type testStateRepository struct {
	state       Data
	initialized bool
	commits     int
	fail        error
}

func (r *testStateRepository) Load() (Data, error) {
	if !r.initialized {
		return Data{}, os.ErrNotExist
	}
	return clone(r.state), nil
}
func (r *testStateRepository) Initialize(d Data) error {
	r.state = clone(d)
	r.initialized = true
	return nil
}
func (r *testStateRepository) Commit(previous, next Data) error {
	if r.fail != nil {
		return r.fail
	}
	r.state = clone(next)
	r.commits++
	return nil
}
func TestTypedRepositoryCommitAndRollback(t *testing.T) {
	r := &testStateRepository{}
	s, err := openFixtureRepository("", r)
	if err != nil {
		t.Fatal(err)
	}
	if !r.initialized {
		t.Fatal("missing initialization")
	}
	if _, err = s.NewInvite("home", "owner"); err != nil {
		t.Fatal(err)
	}
	if r.commits != 1 || len(r.state.Invites) != 1 {
		t.Fatal("commit not persisted")
	}
	r.fail = errors.New("injected transaction failure")
	if _, err = s.NewInvite("home", "owner"); !errors.Is(err, r.fail) {
		t.Fatalf("expected commit failure, got %v", err)
	}
	if len(s.data.Invites) != 1 || len(r.state.Invites) != 1 {
		t.Fatal("failed commit published state")
	}
	r.fail = nil
	restarted, err := openFixtureRepository("", r)
	if err != nil {
		t.Fatal(err)
	}
	if len(restarted.data.Invites) != 1 {
		t.Fatal("committed invite lost on restart")
	}
}

func TestLargeAccessReconciliationRetainsAllDurableAuditEvents(t *testing.T) {
	r := &testStateRepository{}
	s, err := openFixtureRepository("", r)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2100; i++ {
		id := fmt.Sprint(i)
		s.data.Nodes[id] = Node{ID: id, Owner: "alice", Network: "home"}
	}
	if err = s.ReconcileAccess(func(string, string) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if len(r.state.Audit) != 2100 || r.state.Audit[0].Sequence != 1 || r.state.Audit[2099].Sequence != 2100 {
		t.Fatal("lost durable audit events")
	}
	if len(s.data.Audit) != 2000 || s.data.Audit[0].Sequence != 101 {
		t.Fatal("in-memory audit not bounded")
	}
}

func TestBoundedTargetedAuditDoesNotAllocate(t *testing.T) {
	s := &Store{data: Data{Audit: make([]Audit, 2000)}}
	for i := range s.data.Audit {
		s.data.Audit[i].Sequence = uint64(i + 1)
	}
	var sequence uint64 = 2000
	allocs := testing.AllocsPerRun(100, func() { sequence++; s.appendAudit(Audit{Sequence: sequence}) })
	if allocs != 0 {
		t.Fatalf("bounded append allocates: %v", allocs)
	}
	if len(s.data.Audit) != 2000 || s.data.Audit[0].Sequence != sequence-1999 || s.data.Audit[1999].Sequence != sequence {
		t.Fatal("audit history lost order")
	}
}

func TestAtomicAccessNoChangePreservesPeerCache(t *testing.T) {
	r := &testStateRepository{}
	s, err := openFixtureRepository("", r)
	if err != nil {
		t.Fatal(err)
	}
	s.peerIndex = map[string][]string{"home": {"device"}}
	if err = s.AtomicAccessChange(func(prepare func(func(string, string) bool) (Data, Data)) error {
		a, b := prepare(func(string, string) bool { return true })
		if len(a.Networks) != len(b.Networks) {
			t.Fatal("network changed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if s.peerIndex == nil {
		t.Fatal("unchanged reconciliation invalidated cache")
	}
}
