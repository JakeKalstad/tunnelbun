package control

import (
	"crypto/subtle"
	"net/http"
	"regexp"
	"time"
	"tunnelbun/internal/core"
)

var pairHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var pairIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

type clusterPairChallenge struct {
	ID, Hash string
	Expires  time.Time
}

type clusterPairView struct {
	Layout
	Challenge, Name string
}

func (s *Server) clusterPairRequest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.secure || !pairIDPattern.MatchString(id) || !s.store.ClusterPairPending(id) {
		fail(w, 403)
		return
	}
	if !s.allowRateRequest("pair-global", 120) || !s.allowRateRequest("pair:"+id, 12) {
		fail(w, 429)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256)
	var req struct {
		Hash string `json:"hash"`
	}
	if !decode(r, &req) || !pairHashPattern.MatchString(req.Hash) {
		fail(w, 400)
		return
	}
	challenge, err := core.Secret()
	if err != nil {
		fail(w, 500)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.apps.mu.Lock()
	defer s.apps.mu.Unlock()
	now := time.Now()
	if s.apps.pairings == nil {
		s.apps.pairings = make(map[string]clusterPairChallenge)
	}
	for key, p := range s.apps.pairings {
		if !now.Before(p.Expires) {
			delete(s.apps.pairings, key)
		}
		if p.ID == id && p.Hash == req.Hash && now.Before(p.Expires) {
			writeJSON(w, map[string]string{"challenge": key})
			return
		}
	}
	if len(s.apps.pairings) >= 256 {
		fail(w, 429)
		return
	}
	s.apps.pairings[challenge] = clusterPairChallenge{id, req.Hash, now.Add(10 * time.Minute)}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]string{"challenge": challenge})
}

func (s *Server) clusterPairStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.secure || !pairIDPattern.MatchString(id) || !s.store.ClusterConnectorAuthorized(id, bearer(r)) || !s.allowRateRequest("pair-status:"+id, 60) {
		fail(w, 403)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]bool{"paired": true})
}

func (s *Server) clusterPairPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	challenge := r.URL.Query().Get("challenge")
	s.apps.mu.Lock()
	p, ok := s.apps.pairings[challenge]
	s.apps.mu.Unlock()
	if !s.secure || !ok || !time.Now().Before(p.Expires) || !s.store.ClusterPairPending(p.ID) {
		s.browserProblem(w, r, "Pairing unavailable", "Return to the local assistant and request a new pairing, or refresh its status if already approved.", "/applications")
		return
	}
	h := s.store.Snapshot().ExecutionHosts[p.ID]
	w.Header().Set("Cache-Control", "no-store")
	renderHTML(w, "cluster-pair.html", clusterPairView{s.layout(r, "Approve local connection", "applications"), challenge, h.Name}, 200)
}

func (s *Server) clusterPairApprove(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.post(w, r)
	if !ok {
		return
	}
	if !s.secure || !s.allowRateRequest("pair-approve:"+sess.Username, 12) {
		fail(w, 429)
		return
	}
	challenge := r.PostForm.Get("challenge")
	s.apps.mu.Lock()
	p, ok := s.apps.pairings[challenge]
	if !ok || !time.Now().Before(p.Expires) || subtle.ConstantTimeCompare([]byte(r.PostForm.Get("code")), []byte(p.Hash[:8])) != 1 {
		s.apps.mu.Unlock()
		s.browserProblem(w, r, "Pairing not approved", "The code did not match or the request expired. Return to the local assistant and try again.", "/applications")
		return
	}
	err := s.store.ApproveClusterPair(p.ID, p.Hash, sess.Username)
	if err == nil {
		for key, request := range s.apps.pairings {
			if request.ID == p.ID {
				delete(s.apps.pairings, key)
			}
		}
	}
	s.apps.mu.Unlock()
	if err != nil {
		apiError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	renderHTML(w, "cluster-paired.html", s.layout(r, "Connection paired", "applications"), 200)
}
