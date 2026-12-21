package control

import (
	"net/http"
	"strings"
	"time"
	"tunnelbun/internal/core"
)

type executionPage struct {
	Layout
	Hosts         map[string]core.ExecutionHost
	HostID, Token string
}

func (s *Server) executionPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	s.renderExecution(w, r, "", "")
}
func (s *Server) renderExecution(w http.ResponseWriter, r *http.Request, id, token string) {
	d := s.store.Snapshot()
	for k, h := range d.ExecutionHosts {
		if strings.HasPrefix(h.Name, "kube-") {
			delete(d.ExecutionHosts, k)
			continue
		}
		for name, v := range h.Workloads {
			if time.Since(v.Observed) > time.Minute || h.Revoked {
				v.State = "unknown"
				v.GPUStats = core.GPUStats{}
				v.Retention = ""
				v.ZDRControls = ""
				h.Workloads[name] = v
			}
		}
		d.ExecutionHosts[k] = h
	}
	renderHTML(w, "workloads.html", executionPage{s.layout(r, "Agents", "agents"), d.ExecutionHosts, id, token}, 200)
}
func (s *Server) executionAction(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.post(w, r)
	if !ok {
		return
	}
	var e error
	switch r.PostForm.Get("action") {
	case "register":
		if !s.secure || strings.HasPrefix(strings.TrimSpace(r.PostForm.Get("name")), "kube-") {
			fail(w, 400)
			return
		}
		var h core.ExecutionHost
		var token string
		h, token, e = s.store.RegisterExecutionHost(r.PostForm.Get("name"), sess.Username)
		if e == nil {
			s.renderExecution(w, r, h.ID, token)
			return
		}
	case "revoke":
		e = s.store.RevokeExecutionHost(r.PostForm.Get("host"), sess.Username)
	case "running", "stopped":
		e = s.store.SetWorkloadDesired(r.PostForm.Get("host"), r.PostForm.Get("name"), r.PostForm.Get("generation"), r.PostForm.Get("action"), sess.Username)
	default:
		fail(w, 400)
		return
	}
	if e != nil {
		apiError(w, e)
		return
	}
	http.Redirect(w, r, "/agents", 303)
}
func (s *Server) executionPoll(w http.ResponseWriter, r *http.Request) {
	if !s.secure || s.store.ClusterConnectorAuthorized(r.PathValue("id"), bearer(r)) {
		fail(w, 403)
		return
	}
	var req struct {
		Workloads []core.WorkloadReport `json:"workloads"`
		Complete  bool                  `json:"complete"`
	}
	if !decode(r, &req) {
		fail(w, 400)
		return
	}
	v, e := s.store.PollExecutionHostInventory(r.PathValue("id"), bearer(r), req.Workloads, req.Complete)
	if e != nil {
		apiError(w, e)
		return
	}
	writeJSON(w, map[string]any{"workloads": v})
}
