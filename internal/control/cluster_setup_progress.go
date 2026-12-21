package control

import (
	"net/http"
	"time"
	"tunnelbun/internal/core"
)

// Setup reports deliberately carry no cluster identity, paths, commands,
// credentials or output. They cannot register a namespace or dispatch jobs.
const clusterSetupTTL = 15 * time.Minute

type clusterSetupProgress struct {
	Phase      string    `json:"phase"`
	Status     string    `json:"status"`
	Seen       time.Time `json:"-"`
	Historical bool      `json:"-"`
}

func (p clusterSetupProgress) Valid() bool {
	switch p.Phase {
	case "authorize", "namespace", "policy", "credentials", "configured", "service":
	default:
		return false
	}
	return p.Status == "running" || p.Status == "failed" || p.Status == "complete" || p.Status == "declined"
}

func (p clusterSetupProgress) Message() string {
	var stage string
	switch p.Phase {
	case "authorize":
		stage = "Registration verified; awaiting local approval"
	case "namespace":
		stage = "Creating dedicated Kubernetes namespaces and permissions"
	case "policy":
		stage = "Checking restricted workload policy"
	case "credentials":
		stage = "Creating scoped connector credentials"
	case "configured":
		stage = "Local connector configuration saved"
	case "service":
		stage = "Starting the local connector"
	default:
		return ""
	}
	if p.Historical {
		return "Last saved setup step: " + stage + " (" + p.Status + "). Refresh or resume locally; live health is not established."
	}
	switch p.Status {
	case "failed":
		return stage + " — could not complete. Review the local assistant and retry using this connection."
	case "declined":
		return stage + " — cancelled locally. No further steps will run."
	case "complete":
		return stage + " — completed. Waiting for a healthy live connector report."
	default:
		return stage + "."
	}
}

func (s *Server) clusterSetupReport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	token := bearer(r)
	if !s.secure || !s.store.ActivateLegacyCluster(id, token) {
		fail(w, http.StatusForbidden)
		return
	}
	if !s.allowRateRequest("cluster-setup:"+id, 60) {
		fail(w, http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512)
	var report clusterSetupProgress
	if !decode(r, &report) || !report.Valid() {
		fail(w, http.StatusBadRequest)
		return
	}
	s.apps.mu.Lock()
	defer s.apps.mu.Unlock()
	if !s.store.ClusterConnectorAuthorized(id, token) {
		fail(w, http.StatusForbidden)
		return
	}
	if s.apps.connectors == nil {
		s.apps.connectors = map[string]appConnector{}
	}
	c := s.apps.expire(s.apps.connectors[id], time.Now())
	// An active healthy connector takes precedence over provisioning reports.
	// In particular a setup report never rewrites or clears the existing scope.
	if !c.Fresh || !c.Healthy {
		if err := s.store.RecordClusterSetup(id, token, core.ClusterSetupRecord{Phase: report.Phase, Status: report.Status}); err != nil {
			apiError(w, err)
			return
		}
		report.Seen = time.Now()
		c.Setup = report
		s.apps.connectors[id] = c
	}
	writeJSON(w, map[string]bool{"accepted": true})
}
