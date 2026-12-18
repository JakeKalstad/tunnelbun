package core

import (
	"errors"
	"fmt"
	"testing"
)

type targetedTestRepository struct {
	testStateRepository
	writes int
}

func (r *targetedTestRepository) apply(fn func()) error {
	r.writes++
	if r.fail != nil {
		return r.fail
	}
	fn()
	return nil
}
func (r *targetedTestRepository) CommitDeviceEnrollment(n Node, _, hash string, _ Invite, a Audit) error {
	return r.apply(func() {
		r.state.Nodes[n.ID] = n
		delete(r.state.Invites, hash)
		r.state.Audit = append(r.state.Audit, a)
	})
}
func (r *targetedTestRepository) CommitDeviceEndpoint(n Node, endpoint string, a Audit) error {
	return r.apply(func() { n.Endpoint = endpoint; r.state.Nodes[n.ID] = n; r.state.Audit = append(r.state.Audit, a) })
}
func (r *targetedTestRepository) CommitAutomationCreation(hash string, k AutomationKey, removed []RemovedAutomationKey, a Audit) error {
	return r.apply(func() {
		if r.state.AutomationKeys == nil {
			r.state.AutomationKeys = map[string]AutomationKey{}
		}
		for _, old := range removed {
			delete(r.state.AutomationKeys, old.Hash)
		}
		r.state.AutomationKeys[hash] = k
		r.state.Audit = append(r.state.Audit, a)
	})
}
func (r *targetedTestRepository) CommitAutomationRevocation(hash string, _ AutomationKey, a Audit) error {
	return r.apply(func() { delete(r.state.AutomationKeys, hash); r.state.Audit = append(r.state.Audit, a) })
}
func (r *targetedTestRepository) CommitWorkloadDesired(id string, w Workload, desired string, a Audit) error {
	return r.apply(func() {
		h := r.state.ExecutionHosts[id]
		w.Desired = desired
		w.Revision++
		h.Workloads[w.Name] = w
		r.state.Audit = append(r.state.Audit, a)
	})
}
func (r *targetedTestRepository) CommitWorkloadInventory(h ExecutionHost, next map[string]Workload) error {
	return r.apply(func() {
		h.Workloads = map[string]Workload{}
		for k, v := range next {
			h.Workloads[k] = v
		}
		r.state.ExecutionHosts[h.ID] = h
	})
}

func TestTargetedEnrollmentAndEndpoint(t *testing.T) {
	r := &targetedTestRepository{}
	s, e := openFixtureRepository("", r)
	if e != nil {
		t.Fatal(e)
	}
	inv, e := s.NewInvite("home", "alice")
	if e != nil {
		t.Fatal(e)
	}
	commits := r.commits
	request := JoinRequest{Name: "desk", PublicKey: key(5), Endpoint: "192.0.2.1:51820"}
	r.fail = errors.New("injected")
	if _, e = s.Join(inv, request); !errors.Is(e, r.fail) {
		t.Fatal(e)
	}
	if len(s.data.Nodes) != 0 || len(s.data.Invites) != 1 {
		t.Fatal("failed enrolment published")
	}
	r.fail = nil
	n, e := s.Join(inv, request)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Join(inv, request); !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
	r.fail = errors.New("injected")
	if e = s.SetEndpoint("home", n.ID, "192.0.2.2:51820", "admin"); !errors.Is(e, r.fail) {
		t.Fatal(e)
	}
	if s.data.Nodes[n.ID].Endpoint != request.Endpoint {
		t.Fatal("failed endpoint published")
	}
	r.fail = nil
	if e = s.SetEndpoint("home", n.ID, "192.0.2.2:51820", "admin"); e != nil {
		t.Fatal(e)
	}
	if r.commits != commits {
		t.Fatal("used snapshot commit")
	}
	restarted, e := openFixtureRepository("", r)
	if e != nil {
		t.Fatal(e)
	}
	if restarted.data.Nodes[n.ID].Endpoint != "192.0.2.2:51820" || len(restarted.data.Invites) != 0 {
		t.Fatal("lost targeted writes")
	}
}
func TestTargetedAutomationLifecycle(t *testing.T) {
	r := &targetedTestRepository{}
	s, e := openFixtureRepository("", r)
	if e != nil {
		t.Fatal(e)
	}
	token, e := s.CreateAutomationKey("alice", "key", "home", "read", 1, 1)
	if e != nil {
		t.Fatal(e)
	}
	k, ok := s.AutomationKey(token)
	if !ok {
		t.Fatal("key missing")
	}
	if _, e = s.CreateAutomationKey("alice", "KEY", "home", "read", 1, 1); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	r.fail = errors.New("injected")
	if _, e = s.CreateAutomationKey("alice", "KEY", "home", "read", 1, 2); !errors.Is(e, r.fail) {
		t.Fatal(e)
	}
	if _, ok = s.AutomationKey(token); !ok {
		t.Fatal("pruned on failure")
	}
	if e = s.RevokeAutomationKey("alice", k.ID); !errors.Is(e, r.fail) {
		t.Fatal(e)
	}
	r.fail = nil
	token2, e := s.CreateAutomationKey("alice", "key", "home", "read", 1, 2)
	if e != nil {
		t.Fatal(e)
	}
	if _, ok = s.AutomationKey(token); ok {
		t.Fatal("old credential retained")
	}
	k, ok = s.AutomationKey(token2)
	if !ok {
		t.Fatal("replacement missing")
	}
	if e = s.RevokeAutomationKey("other", k.ID); !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
	if e = s.RevokeAutomationKey("alice", k.ID); e != nil {
		t.Fatal(e)
	}
	service, e := s.CreateServiceKey("admin", "service", "home", 1)
	if e != nil {
		t.Fatal(e)
	}
	k, ok = s.AutomationKey(service)
	if !ok || !k.Service {
		t.Fatal("missing service")
	}
	if e = s.RevokeServiceKey("admin", k.ID); e != nil {
		t.Fatal(e)
	}
	if r.commits != 0 || len(r.state.AutomationKeys) != 0 {
		t.Fatal("unexpected snapshot or surviving credential")
	}
}
func TestTargetedWorkloadLifecycle(t *testing.T) {
	r := &targetedTestRepository{}
	s, e := openFixtureRepository("", r)
	if e != nil {
		t.Fatal(e)
	}
	h, token, e := s.RegisterExecutionHost("worker", "admin")
	if e != nil {
		t.Fatal(e)
	}
	report := WorkloadReport{Name: "inference", Generation: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", State: "inactive"}
	commits := r.commits
	if _, e = s.PollExecutionHost(h.ID, token, []WorkloadReport{report}); e != nil {
		t.Fatal(e)
	}
	r.fail = errors.New("injected")
	if e = s.SetWorkloadDesired(h.ID, report.Name, report.Generation, "running", "admin"); !errors.Is(e, r.fail) {
		t.Fatal(e)
	}
	if s.data.ExecutionHosts[h.ID].Workloads[report.Name].Revision != 0 {
		t.Fatal("revision published after failure")
	}
	r.fail = nil
	if e = s.SetWorkloadDesired(h.ID, report.Name, report.Generation, "running", "admin"); e != nil {
		t.Fatal(e)
	}
	writes := r.writes
	if e = s.SetWorkloadDesired(h.ID, report.Name, report.Generation, "running", "admin"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.PollExecutionHost(h.ID, token, []WorkloadReport{report}); e != nil {
		t.Fatal(e)
	}
	if r.writes != writes {
		t.Fatal("idempotent command or stable poll wrote")
	}
	replacement := report
	replacement.Generation = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	r.fail = errors.New("injected")
	if _, e = s.PollExecutionHostInventory(h.ID, token, []WorkloadReport{replacement}, true); !errors.Is(e, r.fail) {
		t.Fatal(e)
	}
	if s.data.ExecutionHosts[h.ID].Workloads[report.Name].Revision != 1 {
		t.Fatal("inventory changed on failure")
	}
	r.fail = nil
	if _, e = s.PollExecutionHostInventory(h.ID, token, []WorkloadReport{replacement}, true); e != nil {
		t.Fatal(e)
	}
	if e = s.SetWorkloadDesired(h.ID, report.Name, report.Generation, "stopped", "admin"); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	if r.commits != commits {
		t.Fatal("snapshot write")
	}
	restarted, e := openFixtureRepository("", r)
	if e != nil {
		t.Fatal(e)
	}
	if w := restarted.data.ExecutionHosts[h.ID].Workloads[report.Name]; w.Generation != replacement.Generation || w.Revision != 0 || w.Desired != "" {
		t.Fatal("replacement lost")
	}
}

// Compare the same domain operation using snapshot and targeted repository
// paths. These are in-memory mocks, not a database throughput benchmark.
func BenchmarkEndpointMutation(b *testing.B) {
	for _, size := range []int{100, 1000, 10000} {
		for _, direct := range []bool{false, true} {
			b.Run(fmt.Sprintf("nodes=%d/targeted=%t", size, direct), func(b *testing.B) {
				var repo StateRepository[Data]
				if direct {
					repo = &targetedTestRepository{}
				} else {
					repo = &testStateRepository{}
				}
				s, e := openFixtureRepository("", repo)
				if e != nil {
					b.Fatal(e)
				}
				// Synthetic unrelated devices isolate whole-state copy costs.
				for i := 0; i < size; i++ {
					id := fmt.Sprint(i)
					s.data.Nodes[id] = Node{ID: id, Network: "home"}
				}
				if e = repo.Commit(Data{}, s.data); e != nil {
					b.Fatal(e)
				}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if e = s.SetEndpoint("home", "0", "192.0.2.1:51820", "admin"); e != nil {
						b.Fatal(e)
					}
				}
			})
		}
	}
}
