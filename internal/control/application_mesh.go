package control

import (
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"time"
	"tunnelbun/internal/core"
)

// Publications are intentionally volatile: a controller restart requires
// explicit re-publication and cannot silently reopen application ports.
const meshLeaseSeconds = 20
const maxMeshPublications = 8

type meshPublication struct {
	ID, Name, UID, Node, IP, Network, DNS string
	Port, Target                          int
	Devices                               []string
}
type meshLease struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	UID    string   `json:"uid"`
	IP     string   `json:"ip"`
	Port   int      `json:"port"`
	Target int      `json:"target"`
	Allow  []string `json:"allow"`
}
type meshDisplay struct {
	DNS, IP       string
	Port, Devices int
	Ready         bool
}
type meshDevice struct {
	ID, Name, IP, Network string
}

func meshNode(d core.Data, id, ip string) (core.Node, bool) {
	n, ok := d.Nodes[id]
	a, e := netip.ParseAddr(ip)
	return n, ok && !n.Revoked && !n.Static && n.IP == ip && e == nil && a.Is4() && a.IsPrivate()
}
func meshAllowed(d core.Data, p meshPublication) []string {
	host, ok := meshNode(d, p.Node, p.IP)
	if !ok || host.Network != p.Network {
		return nil
	}
	// Existing restricted-network grants remain an additional prerequisite.
	policy := d.AccessPolicies[p.Network]
	out := []string{}
	for _, id := range p.Devices {
		n, ok := d.Nodes[id]
		ip, e := netip.ParseAddr(n.IP)
		if !ok || n.Revoked || n.Network != p.Network || n.ID == host.ID || e != nil || !ip.Is4() || !ip.IsPrivate() {
			continue
		}
		if policy.Restricted {
			granted := false
			for _, rule := range policy.Rules {
				if rule.Source == n.ID && rule.Destination == host.ID && rule.Protocol == "tcp" && rule.Port == p.Port {
					granted = true
					break
				}
			}
			if !granted {
				continue
			}
		}
		out = append(out, n.IP)
	}
	sort.Strings(out)
	return out
}
func meshApp(c appConnector, p meshPublication) bool {
	if c.MeshNode != p.Node || c.MeshIP != p.IP || !c.Healthy || !c.Fresh {
		return false
	}
	for _, a := range c.Apps {
		if a.Name == p.Name && a.UID == p.UID && a.Port == p.Target && a.Ready > 0 && a.Replicas > 0 && a.Service {
			return true
		}
	}
	return false
}
func meshLeases(d core.Data, c appConnector, zdr bool) []meshLease {
	out := []meshLease{}
	if zdr || c.Revoked {
		return out
	}
	for _, p := range c.Publications {
		allow := meshAllowed(d, p)
		if len(allow) > 0 && meshApp(c, p) {
			out = append(out, meshLease{p.ID, p.Name, p.UID, p.IP, p.Port, p.Target, allow})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
func (s *Server) applicationMeshAction(w http.ResponseWriter, r *http.Request, actor, id, action string) {
	if err := s.reconcileAccess(); err != nil {
		apiError(w, err)
		return
	}
	d := s.store.Snapshot()
	h, ok := d.ExecutionHosts[id]
	if !ok || h.Revoked {
		s.browserProblem(w, r, "Connection unavailable", "The selected connection is no longer active. Refresh Applications and choose an available connection.", "/applications")
		return
	}
	name := r.PostForm.Get("name")
	if !appName.MatchString(name) {
		fail(w, 400)
		return
	}
	back := "/applications?connector=" + url.QueryEscape(id)
	s.apps.mu.Lock()
	defer s.apps.mu.Unlock()
	c := s.apps.expire(s.apps.connectors[id], time.Now())
	if action == "unpublish" {
		if _, ok := c.Publications[name]; !ok {
			fail(w, 404)
			return
		}
		if err := s.store.AuditClusterApplication(id, action, name, actor); err != nil {
			apiError(w, err)
			return
		}
		delete(c.Publications, name)
		s.apps.connectors[id] = c
		http.Redirect(w, r, back, 303)
		return
	}
	if s.settings.ZeroDataRetention || !c.Fresh || !c.Healthy || c.Job != nil {
		http.Error(w, "A healthy mesh-enabled connector is required in standard retention mode.", 409)
		return
	}
	n, ok := meshNode(d, c.MeshNode, c.MeshIP)
	if !ok {
		http.Error(w, "Enable mesh access on the connector first.", 409)
		return
	}
	port, err := strconv.Atoi(r.PostForm.Get("mesh_port"))
	if err != nil || port < 1024 || port > 65535 {
		http.Error(w, "Choose a TCP port between 1024 and 65535.", 400)
		return
	}
	var app appReport
	for _, a := range c.Apps {
		if a.Name == name && a.UID == r.PostForm.Get("uid") {
			app = a
		}
	}
	if app.UID == "" || !app.Service || app.Ready == 0 || app.Replicas == 0 {
		http.Error(w, "Wait for a ready application and refresh.", 409)
		return
	}
	devices := r.PostForm["device"]
	if len(devices) < 1 || len(devices) > 32 {
		http.Error(w, "Choose between 1 and 32 enrolled devices.", 400)
		return
	}
	seen := map[string]bool{}
	for _, device := range devices {
		src, ok := d.Nodes[device]
		if !ok || src.Revoked || src.Network != n.Network || src.ID == n.ID || seen[device] {
			http.Error(w, "Choose distinct active devices on the host network.", 400)
			return
		}
		seen[device] = true
	}
	p := meshPublication{Name: name, UID: app.UID, Node: n.ID, IP: n.IP, Network: n.Network, DNS: name + "." + c.Namespace + ".apps.home.arpa", Port: port, Target: app.Port, Devices: append([]string(nil), devices...)}
	if len(meshAllowed(d, p)) != len(devices) {
		http.Error(w, "Network access policy must also allow each selected device to reach this host and port.", 400)
		return
	}
	if _, exists := c.Publications[name]; !exists && len(c.Publications) >= maxMeshPublications {
		http.Error(w, "Connector publication limit reached.", 409)
		return
	}
	for cid, other := range s.apps.connectors {
		for k, existing := range other.Publications {
			if cid == id && k == name {
				continue
			}
			if (existing.IP == p.IP && existing.Port == p.Port) || (existing.Network == p.Network && existing.DNS == p.DNS) {
				http.Error(w, "This mesh port or internal DNS name is already reserved.", 409)
				return
			}
		}
	}
	p.ID, err = core.Secret()
	if err != nil {
		fail(w, 500)
		return
	}
	if err = s.store.AuditClusterApplication(id, action, name, actor); err != nil {
		apiError(w, err)
		return
	}
	if c.Publications == nil {
		c.Publications = map[string]meshPublication{}
	}
	c.Publications[name] = p
	s.apps.connectors[id] = c
	http.Redirect(w, r, back, 303)
}

func (s *Server) applicationDNS(network string) []core.ApplicationDNSRecord {
	if s.settings.ZeroDataRetention {
		return nil
	}
	d := s.store.Snapshot()
	s.apps.mu.Lock()
	defer s.apps.mu.Unlock()
	var out []core.ApplicationDNSRecord
	for id, c := range s.apps.connectors {
		h, ok := d.ExecutionHosts[id]
		if !ok || h.Revoked {
			continue
		}
		c = s.apps.expire(c, time.Now())
		// DNS is discovery, not access control; only advertise recently acknowledged listeners.
		if time.Since(c.Seen) > meshLeaseSeconds*time.Second {
			continue
		}
		for _, p := range c.Publications {
			if p.Network == network && c.MeshReady[p.ID] && meshApp(c, p) && len(meshAllowed(d, p)) > 0 {
				out = append(out, core.ApplicationDNSRecord{Name: p.DNS, IP: p.IP})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
