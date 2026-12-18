package control

import (
	"encoding/json"
	"io"
	"tunnelbun/internal/core"
	"net/http"
)

func (s *Server) discoveryAPI(w http.ResponseWriter, r *http.Request) {
	token := bearer(r)
	if token == "" {
		fail(w, 401)
		return
	}
	if e := s.reconcileAccess(); e != nil {
		apiError(w, e)
		return
	}
	id := r.PathValue("id")
	if r.Method == "POST" {
		r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
		var report core.DiscoveryReport
		d := json.NewDecoder(r.Body)
		d.DisallowUnknownFields()
		if d.Decode(&report) != nil || d.Decode(new(any)) != io.EOF {
			fail(w, 400)
			return
		}
		if e := s.store.ReportDiscovery(id, token, report); e != nil {
			apiError(w, e)
			return
		}
		writeJSON(w, map[string]bool{"OK": true})
		return
	}
	v, e := s.store.NodeDiscovery(id, token)
	if e != nil {
		apiError(w, e)
		return
	}
	writeJSON(w, v)
}

type discoveryView struct {
	Layout
	Network core.Network
	Gateway core.Gateway
	Report  core.DiscoveryReport
}

func (s *Server) discoveryPage(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.idp.Auth(r)
	if !ok {
		http.Redirect(w, r, "/login", 303)
		return
	}
	id := r.PathValue("id")
	if !allowed(u, id) {
		fail(w, 403)
		return
	}
	d := s.store.Snapshot()
	v := discoveryView{Layout: s.layout(r, "LAN discovery", "network"), Gateway: d.Gateways[id], Report: s.store.Discovery(id)}
	for _, n := range d.Networks {
		if n.ID == id {
			v.Network = n
			break
		}
	}
	if v.Network.ID == "" {
		fail(w, 404)
		return
	}
	renderHTML(w, "discovery.html", v, 200)
}
