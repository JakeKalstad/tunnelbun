package core

import (
	"crypto/subtle"
	"regexp"
	"sort"
	"strings"
	"time"
)

var workloadGeneration = regexp.MustCompile(`^[a-f0-9]{32}$`)

var workloadGPU = regexp.MustCompile(`^GPU-[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)

var workloadName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

type WorkloadReport struct {
	Name        string   `json:"name"`
	Generation  string   `json:"generation"`
	State       string   `json:"state"`
	GPU         string   `json:"gpu,omitempty"`
	Runtime     string   `json:"runtime,omitempty"`
	Retention   string   `json:"retention,omitempty"`
	ZDRControls string   `json:"zdr_controls,omitempty"`
	CPUPercent  int      `json:"cpu_percent,omitempty"`
	MemoryMiB   int      `json:"memory_mib,omitempty"`
	TasksMax    int      `json:"tasks_max,omitempty"`
	BootState   string   `json:"boot_state,omitempty"`
	GPUStats    GPUStats `json:"gpu_stats"`
}

// GPUStats describes the entire physical GPU, not consumption attributable to one workload.
type GPUStats struct {
	Available   bool `json:"available"`
	UsedMiB     int  `json:"used_mib"`
	TotalMiB    int  `json:"total_mib"`
	Utilization int  `json:"utilization"`
}

func validWorkloadReport(r WorkloadReport) bool {
	if !workloadName.MatchString(r.Name) || !workloadGeneration.MatchString(r.Generation) || (r.GPU != "" && !workloadGPU.MatchString(r.GPU)) {
		return false
	}
	switch r.Runtime {
	case "", "custom", "pipkin", "hermes", "vllm", "ollama", "langgraph":
	default:
		return false
	}
	switch r.Retention {
	case "", "standard", "zdr":
	default:
		return false
	}
	switch r.ZDRControls {
	case "":
	case "unverified":
		if r.Retention != "zdr" {
			return false
		}
	case "verified":
		if r.Retention != "zdr" || r.State != "active" {
			return false
		}
	default:
		return false
	}
	switch r.BootState {
	case "", "enabled", "disabled", "static", "masked", "unknown":
	default:
		return false
	}
	if r.CPUPercent < 0 || r.CPUPercent > 64000 || r.MemoryMiB < 0 || r.MemoryMiB > 1048576 || r.TasksMax < 0 || r.TasksMax > 4096 {
		return false
	}
	g := r.GPUStats
	if g.Available {
		return r.GPU != "" && g.TotalMiB > 0 && g.TotalMiB <= 1048576 && g.UsedMiB >= 0 && g.UsedMiB <= g.TotalMiB && g.Utilization >= 0 && g.Utilization <= 100
	}
	return g.UsedMiB == 0 && g.TotalMiB == 0 && g.Utilization == 0
}

type Workload struct {
	WorkloadReport
	Desired  string    `json:"desired"`
	Revision uint64    `json:"revision"`
	Observed time.Time `json:"observed"`
}
type ExecutionHost struct {
	ID, Name, TokenHash string
	Revoked             bool
	Seen                time.Time
	Workloads           map[string]Workload
	AIWorkspaces        []string           `json:",omitempty"`
	ClusterSetup        ClusterSetupRecord `json:",omitempty"`
	AIPlans             map[string]AIPlan  `json:",omitempty"`
}

// Observations are deliberately process-local. A controller restart makes all
// hosts unknown until authenticated reports arrive; desired revisions survive.
type hostObservation struct {
	seen      time.Time
	workloads map[string]Workload
}

func mergeObservation(w, observed Workload) Workload {
	if observed.Generation == w.Generation && !observed.Observed.IsZero() {
		w.WorkloadReport = observed.WorkloadReport
		w.Observed = observed.Observed
	} else {
		w.WorkloadReport = WorkloadReport{Name: w.Name, Generation: w.Generation, State: "unknown"}
		w.Observed = time.Time{}
	}
	return w
}

func (s *Store) RegisterExecutionHost(name, actor string) (ExecutionHost, string, error) {
	return s.registerExecutionHost(name, actor, false)
}

func (s *Store) RegisterPairableCluster(name, actor string) (ExecutionHost, string, error) {
	if !strings.HasPrefix(name, "kube-") {
		return ExecutionHost{}, "", ErrInvalid
	}
	return s.registerExecutionHost(name, actor, true)
}

func (s *Store) registerExecutionHost(name, actor string, pairable bool) (ExecutionHost, string, error) {
	if !ValidName(name) {
		return ExecutionHost{}, "", ErrInvalid
	}
	id, e := Secret()
	if e != nil {
		return ExecutionHost{}, "", e
	}
	token, e := Secret()
	if e != nil {
		return ExecutionHost{}, "", e
	}
	h := ExecutionHost{ID: id, Name: name, TokenHash: Hash(token), Workloads: map[string]Workload{}}
	if pairable {
		h.TokenHash = "pair:" + h.TokenHash
	}
	e = s.change(func(d *Data) error {
		if len(d.ExecutionHosts) >= 128 {
			return ErrFull
		}
		if d.ExecutionHosts == nil {
			d.ExecutionHosts = map[string]ExecutionHost{}
		}
		d.ExecutionHosts[id] = h
		d.audit(actor, "execution-host.register", id)
		return nil
	})
	h.TokenHash = ""
	if e != nil {
		return ExecutionHost{}, "", e
	}
	return h, token, nil
}
func (s *Store) RevokeExecutionHost(id, actor string) error {
	return s.change(func(d *Data) error {
		h, ok := d.ExecutionHosts[id]
		if !ok {
			return ErrInvalid
		}
		if h.Revoked {
			return nil
		}
		h.Revoked = true
		h.AIWorkspaces = nil
		h.AIPlans = nil
		h.ClusterSetup = ClusterSetupRecord{}
		h.TokenHash = ""
		for name, w := range h.Workloads {
			if w.Desired != "stopped" {
				w.Desired = "stopped"
				w.Revision++
				h.Workloads[name] = w
			}
		}
		d.ExecutionHosts[id] = h
		d.audit(actor, "execution-host.revoke", id)
		return nil
	})
}
func (s *Store) SetWorkloadDesired(id, name, generation, desired, actor string) error {
	if desired != "running" && desired != "stopped" {
		return ErrInvalid
	}
	if repo, ok := s.repository.(WorkloadDesiredRepository); ok {
		s.mu.Lock()
		defer s.mu.Unlock()
		h, ok := s.data.ExecutionHosts[id]
		if !ok || h.Revoked {
			return ErrDenied
		}
		w, ok := h.Workloads[name]
		if !ok || w.Generation != generation || (desired == "running" && time.Since(mergeObservation(w, s.hostObservations[id].workloads[name]).Observed) > time.Minute) {
			return ErrInvalid
		}
		if w.Desired == desired {
			return nil
		}
		a := s.nextAudit(actor, "workload."+desired, id+"/"+name)
		if err := repo.CommitWorkloadDesired(id, w, desired, a); err != nil {
			return err
		}
		w.Desired = desired
		w.Revision++
		h.Workloads[name] = w
		s.data.ExecutionHosts[id] = h
		s.appendAudit(a)
		return nil
	}
	return s.change(func(d *Data) error {
		h, ok := d.ExecutionHosts[id]
		if !ok || h.Revoked {
			return ErrDenied
		}
		w, ok := h.Workloads[name]
		if !ok || w.Generation != generation || (desired == "running" && time.Since(mergeObservation(w, s.hostObservations[id].workloads[name]).Observed) > time.Minute) {
			return ErrInvalid
		}
		if w.Desired == desired {
			return nil
		}
		w.Desired = desired
		w.Revision++
		h.Workloads[name] = w
		d.ExecutionHosts[id] = h
		d.audit(actor, "workload."+desired, id+"/"+name)
		return nil
	})
}

// PollExecutionHost accepts partial inventory by default for older clients.
func (s *Store) PollExecutionHost(id, token string, reports []WorkloadReport) ([]Workload, error) {
	return s.PollExecutionHostInventory(id, token, reports, false)
}

// PollExecutionHostInventory persists only inventory membership and generation
// changes. Missing reports in a partial inventory never erase desired state.
func (s *Store) PollExecutionHostInventory(id, token string, reports []WorkloadReport, complete bool) ([]Workload, error) {
	if len(reports) > 64 {
		return nil, ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.data.ExecutionHosts[id]
	if !ok || h.Revoked || token == "" || subtle.ConstantTimeCompare([]byte(h.TokenHash), []byte(Hash(token))) != 1 {
		return nil, ErrDenied
	}
	next := h.Workloads
	copied := false
	copyInventory := func() {
		if copied {
			return
		}
		next = make(map[string]Workload, len(h.Workloads))
		for name, w := range h.Workloads {
			next[name] = mergeObservation(w, Workload{})
		}
		copied = true
	}
	observations := make(map[string]Workload, len(reports))
	result := make([]Workload, 0, len(reports))
	now := time.Now().UTC()
	dirty := false
	for _, r := range reports {
		if !validWorkloadReport(r) {
			return nil, ErrInvalid
		}
		switch r.State {
		case "active", "inactive", "failed", "activating", "deactivating", "unknown":
		default:
			return nil, ErrInvalid
		}
		if _, exists := observations[r.Name]; exists {
			return nil, ErrInvalid
		}
		w, exists := next[r.Name]
		if !exists || w.Generation != r.Generation {
			copyInventory()
			w = Workload{WorkloadReport: WorkloadReport{Name: r.Name, Generation: r.Generation, State: "unknown"}}
			next[r.Name] = w
			dirty = true
		}
		observed := Workload{WorkloadReport: r, Observed: now}
		observations[r.Name] = observed
		result = append(result, mergeObservation(w, observed))
	}
	if complete {
		for name := range next {
			if _, exists := observations[name]; !exists {
				copyInventory()
				delete(next, name)
				dirty = true
			}
		}
	}
	if len(next) > 64 {
		return nil, ErrFull
	}
	if dirty {
		if repo, ok := s.repository.(WorkloadInventoryRepository); ok {
			if err := repo.CommitWorkloadInventory(h, next); err != nil {
				return nil, err
			}
			h.Workloads = next
			h.Seen = time.Time{}
			s.data.ExecutionHosts[id] = h
		} else {
			d := clone(s.data)
			h.Workloads = next
			h.Seen = time.Time{}
			d.ExecutionHosts[id] = h
			if err := s.repository.Commit(s.data, d); err != nil {
				return nil, err
			}
			s.data = d
		}
	}
	if s.hostObservations == nil {
		s.hostObservations = make(map[string]hostObservation)
	}
	// Omitted workloads are immediately unknown, even if previously fresh.
	s.hostObservations[id] = hostObservation{seen: now, workloads: observations}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, nil
}
