package control

import (
	"errors"
	"log"
	"net/http"
	"strings"
	"tunnelbun/internal/core"
)

func (s *Server) networkAction(w http.ResponseWriter, r *http.Request) {
	s.accessMu.Lock()
	defer s.accessMu.Unlock()
	sess, ok := s.post(w, r)
	if !ok {
		return
	}
	f := r.PostForm
	n := core.Network{ID: strings.TrimSpace(f.Get("id")), Name: f.Get("name"), Description: f.Get("description"), Prefix: f.Get("prefix"), Prefix6: strings.TrimSpace(f.Get("prefix6"))}
	var e error
	switch r.PathValue("action") {
	case "create":
		e = s.store.CreateNetwork(n, sess.Username)
	case "update":
		e = s.store.UpdateNetwork(n, sess.Username)
	case "delete":
		s.onboardMu.Lock()
		defer s.onboardMu.Unlock()
		if f.Get("confirm") != n.ID {
			e = core.ErrInvalid
			break
		}
		s.devices.mu.Lock()
		e = s.retireNetwork(n.ID, sess.Username)
		if e == nil {
			for k, v := range s.devices.requests {
				if v.Request.Network == n.ID {
					delete(s.devices.requests, k)
				}
			}
		}
		s.devices.mu.Unlock()
	default:
		fail(w, 404)
		return
	}
	if e != nil {
		status := http.StatusBadRequest
		msg := e.Error()
		if errors.Is(e, core.ErrConflict) || errors.Is(e, core.ErrFull) {
			status = http.StatusConflict
		} else if !errors.Is(e, core.ErrInvalid) {
			status = http.StatusInternalServerError
			msg = "Could not save network changes."
			log.Print("network operation failed")
		}
		v := s.makePage(r, "networks")
		v.Title = "Networks"
		v.Error = msg
		v.Draft = n
		if r.PathValue("action") != "create" {
			s.networkResult(w, r, n.ID, msg, status)
			return
		}
		renderHTML(w, "index.html", v, status)
		return
	}
	dest := networkURL(n.ID)
	if r.PathValue("action") == "delete" {
		dest = "/networks"
	}
	http.Redirect(w, r, dest+"?saved=network", 303)
}
