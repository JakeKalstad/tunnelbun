package control

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"tunnelbun/internal/core"
)

type aiStatus struct {
	Namespace   string `json:"namespace"`
	Phase       string `json:"phase"`
	Mode        string `json:"mode"`
	PipkinImage string `json:"pipkin_image,omitempty"`
}
type aiControlJob struct {
	ID        string `json:"id"`
	Namespace string `json:"namespace"`
	Action    string `json:"action"`
}
type aiWatch struct {
	Namespace       string
	RecoveryCommand string
	RemovalCommand  string
	Status          aiStatus
	Seen            time.Time
}

func (w aiWatch) Fresh() bool { return !w.Seen.IsZero() && time.Since(w.Seen) < appFresh }
func (w aiWatch) Message() string {
	if !w.Fresh() {
		return "Waiting for a fresh connector report (upgrade the connector if necessary)"
	}
	switch w.Status.Phase {
	case "unavailable":
		return "Kubernetes status could not be retrieved. Check the connector connection and refresh."
	case "permission_denied":
		return "Connector lacks permission to inspect a managed workload. Review workspace permissions; do not recreate the workspace."
	case "gpu":
		return "Checking GPU runtime and memory"
	case "gpu_complete":
		return "GPU check passed. If the launcher exited, use the recovery action below."
	case "download_complete":
		return "Model download completed. If the launcher exited, use the recovery action below."
	case "download":
		return "Downloading model weights"
	case "starting":
		return "Starting inference and Pipkin"
	case "ready":
		return "Kubernetes reports all required containers ready"
	case "paused":
		return "Standard workspace stopped"
	case "failed":
		return "Kubernetes reports a failed workload; inspect locally"
	case "empty":
		return "No active workload reported; model storage may remain"
	default:
		return "Waiting for resources"
	}
}
func validAIStatus(p aiStatus) bool {
	if (p.PipkinImage != "" && !officialPipkinDigest(p.PipkinImage)) || !labelName.MatchString(p.Namespace) || (p.Mode != "" && p.Mode != "zdr" && p.Mode != "standard") {
		return false
	}
	switch p.Phase {
	case "unavailable", "permission_denied", "gpu", "gpu_complete", "download_complete", "download", "starting", "ready", "paused", "failed", "empty", "waiting":
		return true
	}
	return false
}

// Register only metadata, never deployment commands or credentials.
func (s *Server) trackAIWorkspace(id, ns, actor string, plan core.AIPlan) error {
	s.apps.mu.Lock()
	defer s.apps.mu.Unlock()
	c := s.apps.expire(s.apps.connectors[id], time.Now())
	if plan.Namespace != ns || plan.Binding != core.Hash(c.Diagnostic.Context+"\x00"+c.Diagnostic.Endpoint+"\x00"+c.Namespace) || !labelName.MatchString(ns) || ns == "default" || strings.HasPrefix(ns, "kube-") || c.ID != id || !c.Fresh || !c.Healthy || ns == c.Namespace || ns == c.Namespace+"-control" {
		return fmt.Errorf("Connection is not ready or workspace name is reserved. Check the connection and retry.")
	}
	if h, ok := s.store.Snapshot().ExecutionHosts[id]; !ok || h.Revoked || !strings.HasPrefix(h.Name, "kube-") {
		return fmt.Errorf("Connection has been revoked or removed.")
	}
	if _, exists := c.AIWatches[ns]; exists {
		return s.store.SaveAIPlan(id, actor, plan)
	}
	if len(c.AIWatches) >= 8 {
		return fmt.Errorf("Eight workspaces are already tracked. Remove an unused workspace from tracking before continuing.")
	}
	if err := s.store.SaveAIPlan(id, actor, plan); err != nil {
		return fmt.Errorf("Could not record workspace tracking. Check controller storage and retry.")
	}
	if c.AIWatches == nil {
		c.AIWatches = map[string]aiWatch{}
	}
	c.AIWatches[ns] = aiWatch{Namespace: ns}
	s.apps.connectors[id] = c
	return nil
}

func (s *Server) aiWatchAction(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.post(w, r)
	if !ok {
		return
	}
	id, ns, action := r.PostForm.Get("connector"), r.PostForm.Get("namespace"), r.PostForm.Get("action")
	_, e := s.changeAIWorkspace(id, ns, action, sess.Username, r.PostForm.Get("confirm_forget"))
	if e != nil {
		apiError(w, e)
		return
	}

	q := url.Values{"guided": {"1"}, "connector": {id}, "manage": {ns}}
	if action == "forget" {
		q.Del("manage")
		q.Set("mode", "manage")
	}
	http.Redirect(w, r, "/quickstart-ai?"+q.Encode()+"#lifecycle", 303)
}
func watchNames(c appConnector) []string {
	out := make([]string, 0, len(c.AIWatches))
	for n := range c.AIWatches {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
func syncAIStatus(c *appConnector, p appPoll, zdr bool) *aiControlJob {
	now := time.Now()
	if c.AIJob != nil && now.Sub(c.AIJobTime) > appJobTTL {
		c.AIJob = nil
		c.AILastResult = "Lifecycle operation expired; check reported state before retrying."
	}
	if p.Healthy {
		for _, v := range p.AIStatus {
			if tracked, ok := c.AIWatches[v.Namespace]; ok {
				tracked.Status = v
				tracked.Seen = now
				c.AIWatches[v.Namespace] = tracked
			}
		}
	}
	if p.AIResult != nil && c.AIJob != nil && c.AIDelivered && p.AIResult.ID == c.AIJob.ID {
		if p.AIResult.Status == "applied" {
			c.AILastResult = "Lifecycle operation accepted; check current workload status."
		} else {
			c.AILastResult = "Lifecycle operation failed or partially applied; inspect locally."
		}
		c.AIJob = nil
	}
	if c.AIJob != nil && !c.AIDelivered && p.Healthy {
		if zdr && c.AIJob.Action == "resume" {
			c.AIJob = nil
			c.AILastResult = "Resume blocked by controller ZDR policy."
			return nil
		}
		c.AIDelivered = true
		return c.AIJob
	}
	return nil
}

// Rehydrate only desired tracking; observations must be reported afresh.
func restoreAIWatches(c *appConnector, names []string) {
	next := make(map[string]aiWatch, len(names))
	for _, ns := range names {
		w := c.AIWatches[ns]
		w.Namespace = ns
		next[ns] = w
	}
	c.AIWatches = next
}

// changeAIWorkspace preserves the same status, retention and ownership gates
// for browser and automation clients.
func (s *Server) changeAIWorkspace(id, ns, action, actor, confirm string) (any, error) {
	if !labelName.MatchString(ns) || ns == "default" || strings.HasPrefix(ns, "kube-") {
		return nil, core.ErrInvalid
	}
	d := s.store.Snapshot()
	h, ok := d.ExecutionHosts[id]
	if !ok || h.Revoked || !strings.HasPrefix(h.Name, "kube-") {
		return nil, core.ErrDenied
	}
	s.apps.mu.Lock()
	defer s.apps.mu.Unlock()
	c := s.apps.expire(s.apps.connectors[id], time.Now())
	restoreAIWatches(&c, s.store.AIWorkspaceNames(id))
	if action != "forget" && (c.ID != id || !c.Fresh || !c.Healthy || ns == c.Namespace || ns == c.Namespace+"-control") {
		return nil, core.ErrConflict
	}
	if c.AIWatches == nil {
		c.AIWatches = map[string]aiWatch{}
	}
	switch action {
	case "watch":
		if _, ok := c.AIWatches[ns]; !ok {
			if len(c.AIWatches) >= 8 {
				return nil, core.ErrConflict
			}
			if e := s.store.SetAIWorkspace(id, ns, actor, true); e != nil {
				return nil, e
			}
			c.AIWatches[ns] = aiWatch{Namespace: ns}
		}
	case "forget":
		if confirm != ns {
			return nil, core.ErrInvalid
		}
		if c.AIJob != nil && c.AIJob.Namespace == ns {
			return nil, core.ErrConflict
		}
		if _, exists := c.AIWatches[ns]; exists {
			if e := s.store.SetAIWorkspace(id, ns, actor, false); e != nil {
				return nil, e
			}
			delete(c.AIWatches, ns)
		}
	case "stop", "resume":
		watched, ok := c.AIWatches[ns]
		if !ok || !watched.Fresh() || watched.Status.Phase == "unavailable" || watched.Status.Phase == "permission_denied" || watched.Status.Phase == "empty" || c.AIJob != nil {
			return nil, core.ErrConflict
		}
		if action == "resume" && (s.settings.ZeroDataRetention || watched.Status.Mode != "standard" || watched.Status.Phase != "paused") {
			return nil, core.ErrDenied
		}
		if e := s.store.AuditClusterApplication(id, "ai-"+action, ns, actor); e != nil {
			return nil, e
		}
		secret, e := core.Secret()
		if e != nil {
			return nil, e
		}
		c.AIJob = &aiControlJob{ID: secret, Namespace: ns, Action: action}
		c.AIJobTime = time.Now()
		c.AIDelivered = false
		c.AILastResult = "Lifecycle operation queued."
	default:
		return nil, core.ErrInvalid
	}
	if s.apps.connectors == nil {
		s.apps.connectors = map[string]appConnector{}
	}
	s.apps.connectors[id] = c
	if action == "stop" || action == "resume" {
		return map[string]any{"queued": true, "job_id": c.AIJob.ID, "connector": id, "namespace": ns, "action": action}, nil
	}
	return map[string]bool{"saved": true}, nil
}
