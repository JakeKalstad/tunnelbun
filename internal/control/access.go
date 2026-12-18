package control

import (
	"encoding/json"
	"errors"
	"tunnelbun/internal/core"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"time"
)

type accessView struct {
	Layout
	Networks []core.Network
	Network  core.Network
	Policy   core.AccessPolicy
	Devices  []core.Node
	Nodes    map[string]core.Node
	Gateway  core.Gateway
	Status   string
}

func (s *Server) accessRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /access-policy", s.accessPage)
	m.HandleFunc("POST /access-policy", s.accessPage)
	m.HandleFunc("GET /audit/export", s.auditExport)
	m.HandleFunc("GET /audit/history", s.auditHistory)
}
func (s *Server) accessPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" {
		s.accessMu.Lock()
		defer s.accessMu.Unlock()
	} else {
		s.accessMu.RLock()
		defer s.accessMu.RUnlock()
	}
	if _, ok := s.auth(r); !ok {
		fail(w, 403)
		return
	}
	d := s.store.Snapshot()
	id := r.URL.Query().Get("network")
	status := 200
	v := accessView{Layout: s.layout(r, "Network access policy", "access-policy"), Networks: d.Networks, Nodes: d.Nodes}
	if r.Method == "POST" {
		sess, ok := s.post(w, r)
		if !ok {
			return
		}
		id = r.PostForm.Get("network")
		p := d.AccessPolicies[id]
		var e error
		switch r.PostForm.Get("action") {
		case "enable":
			if r.PostForm.Get("confirm") != id || p.Restricted {
				e = core.ErrInvalid
			} else {
				p.Restricted = true
			}
		case "disable":
			if r.PostForm.Get("confirm") != id || !p.Restricted {
				e = core.ErrInvalid
			} else {
				p = core.AccessPolicy{}
			}
		case "add", "remove":
			port, err := strconv.Atoi(r.PostForm.Get("port"))
			if !p.Restricted || err != nil {
				e = core.ErrInvalid
				break
			}
			target := core.AccessRule{Source: r.PostForm.Get("source"), Destination: r.PostForm.Get("destination"), Protocol: r.PostForm.Get("protocol"), Port: port}
			rules := []core.AccessRule{}
			found := false
			for _, g := range p.Rules {
				if g == target {
					found = true
					if r.PostForm.Get("action") == "remove" {
						continue
					}
				}
				a, aok := d.Nodes[g.Source]
				b, bok := d.Nodes[g.Destination]
				if aok && bok && !a.Revoked && !b.Revoked {
					rules = append(rules, g)
				}
			}
			if r.PostForm.Get("action") == "add" {
				if found {
					e = core.ErrInvalid
				} else {
					rules = append(rules, target)
				}
			} else if !found {
				e = core.ErrInvalid
			}
			p.Rules = rules
		default:
			e = core.ErrInvalid
		}
		if e == nil {
			e = s.store.SetAccessPolicy(id, sess.Username, p)
		}
		if e == nil {
			http.Redirect(w, r, "/access-policy?network="+url.QueryEscape(id)+"&saved=policy", 303)
			return
		}
		status = 400
		v.Error = "Invalid policy change. Check the selected devices and confirmation."
		if errors.Is(e, core.ErrConflict) {
			status = 409
			v.Error = e.Error()
		} else if !errors.Is(e, core.ErrInvalid) {
			status = 500
			v.Error = "Could not save policy."
		} else {
			v.Error = e.Error()
		}
	}
	if id == "" && len(d.Networks) > 0 {
		id = d.Networks[0].ID
	}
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
	v.Policy = d.AccessPolicies[id]
	v.Gateway = d.Gateways[id]
	for _, n := range d.Nodes {
		if n.Network == id && !n.Revoked {
			v.Devices = append(v.Devices, n)
		}
	}
	sort.Slice(v.Devices, func(i, j int) bool {
		return v.Devices[i].Name < v.Devices[j].Name || (v.Devices[i].Name == v.Devices[j].Name && v.Devices[i].ID < v.Devices[j].ID)
	})
	v.Status = "Standard network"
	if v.Policy.Restricted {
		h := s.store.Health(v.Gateway.NodeID)
		v.Status = "Restricted · awaiting gateway verification"
		if !h.Observed.IsZero() && h.AccessPolicyVersion == 1 && h.Firewall && h.Tunnel && h.Revision == core.GatewayPolicyRevision(d, id) {
			v.Status = "Restricted · applied (reported)"
		}
	}
	if r.URL.Query().Get("saved") == "policy" {
		v.Notice = "Policy saved. Wait for the gateway to report the new revision and test traffic from a peer."
	}
	renderHTML(w, "access-policy.html", v, status)
}
func (s *Server) auditExport(w http.ResponseWriter, r *http.Request) {
	s.accessMu.RLock()
	defer s.accessMu.RUnlock()
	if _, ok := s.auth(r); !ok {
		fail(w, 403)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="tunnelbun-audit.json"`)
	_ = json.NewEncoder(w).Encode(map[string]any{"exported_at": time.Now().UTC(), "retention": "rolling registry events, not immutable audit storage", "network_events": s.store.Snapshot().Audit, "identity_events": s.idp.Store.Snapshot().Audit})
}

// auditHistory exports a bounded page suitable for incremental external collection.
func (s *Server) auditHistory(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.auth(r); !ok {
		fail(w, 403)
		return
	}
	if s.settings.AuditHistory == nil {
		fail(w, 503)
		return
	}
	after, limit := int64(0), int64(200)
	var err error
	if q := r.URL.Query().Get("after"); q != "" {
		after, err = strconv.ParseInt(q, 10, 64)
		if err != nil || after < 0 {
			fail(w, 400)
			return
		}
	}
	if q := r.URL.Query().Get("limit"); q != "" {
		limit, err = strconv.ParseInt(q, 10, 64)
		if err != nil || limit < 1 || limit > 1000 {
			fail(w, 400)
			return
		}
	}
	rows, err := s.settings.AuditHistory(after, int(limit))
	if err != nil {
		fail(w, 500)
		return
	}
	if len(rows) > 0 {
		after = rows[len(rows)-1].ID
	}
	writeJSON(w, map[string]any{"events": rows, "next_after": after, "may_have_more": len(rows) == int(limit)})
}
