package control

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"

	"tunnelbun/internal/core"
)

type remoteService struct {
	Name string
	Port int
}

var remoteServices = []remoteService{
	{"SSH", 22}, {"Remote Desktop (RDP)", 3389}, {"VNC", 5900}, {"HTTPS", 443},
}

func remoteServiceName(port int) string {
	for _, service := range remoteServices {
		if service.Port == port {
			return service.Name
		}
	}
	return "TCP service"
}

type remoteGrant struct {
	Source, Destination        core.Node
	Port                       int
	Service, Endpoint, Command string
}

type remoteTarget struct {
	Name, IP, SSH, RDP, VNC string
}

type remoteAccessView struct {
	Layout
	StandardTargets     []remoteTarget
	TargetPager         Pager
	LAN, LAN6           string
	Networks            []core.Network
	Network             core.Network
	Restricted, Applied bool
	Devices, Sources    []core.Node
	Services            []remoteService
	Grants              []remoteGrant
}

func (s *Server) remoteAccess(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		s.accessMu.Lock()
		defer s.accessMu.Unlock()
	} else {
		s.accessMu.RLock()
		defer s.accessMu.RUnlock()
	}
	sess, u, ok := s.requireBrowser(w, r, r.Method == http.MethodPost)
	if !ok {
		return
	}
	if r.Method == http.MethodPost && !s.validBrowserForm(w, r, sess) {
		return
	}
	d := s.store.Snapshot()
	v := remoteAccessView{Layout: s.layout(r, "Remote access", "remote-access"), Services: remoteServices}
	id := r.URL.Query().Get("network")
	if r.Method == http.MethodPost {
		id = r.PostForm.Get("network")
	}
	for _, n := range d.Networks {
		if allowed(u, n.ID) {
			v.Networks = append(v.Networks, n)
		}
	}
	sort.Slice(v.Networks, func(i, j int) bool { return v.Networks[i].ID < v.Networks[j].ID })
	if id == "" && len(v.Networks) != 0 {
		id = v.Networks[0].ID
	}
	for _, n := range v.Networks {
		if n.ID == id {
			v.Network = n
			break
		}
	}
	if id != "" && v.Network.ID == "" {
		fail(w, http.StatusNotFound)
		return
	}
	status := http.StatusOK
	if r.Method == http.MethodPost {
		port, err := strconv.Atoi(r.PostForm.Get("port"))
		action := r.PostForm.Get("action")
		if id == "" || err != nil || port < 1 || port > 65535 || (action != "grant" && action != "remove") {
			v.Error = "Choose a valid network, service and action."
			status = http.StatusBadRequest
		} else {
			// The core checks the exact device IDs, scope, restriction and port
			// under its persistence lock. Never accept a URL, host or command.
			rule := core.AccessRule{Source: r.PostForm.Get("source"), Destination: r.PostForm.Get("destination"), Protocol: "tcp", Port: port}
			err = s.store.ChangeAccessRule(id, sess.Username, rule, action == "grant")
			switch {
			case err == nil:
				http.Redirect(w, r, "/remote-access?network="+url.QueryEscape(id)+"&saved=remote", http.StatusSeeOther)
				return
			case errors.Is(err, core.ErrInvalid):
				v.Error = "Invalid or duplicate permission. Choose distinct active devices in this network; the gateway cannot be the source."
				status = http.StatusBadRequest
			case errors.Is(err, core.ErrConflict):
				v.Error = "Remote access requires a restricted network with an eligible gateway. Check Network access."
				status = http.StatusConflict
			default:
				v.Error = "Could not persist the permission."
				status = http.StatusInternalServerError
			}
		}
	}
	p := d.AccessPolicies[id]
	v.Restricted = p.Restricted
	if v.Network.ID != "" && p.Restricted {
		g := d.Gateways[id]
		h := s.store.Health(g.NodeID)
		v.Applied = core.GatewayEligible(d, id) && !h.Observed.IsZero() && h.Tunnel && h.Firewall && h.Error == "" && h.Forward4 && h.Forward6 && h.AccessPolicyVersion == 1 && h.Revision == core.GatewayPolicyRevision(d, id)
		if u.Admin() {
			for _, n := range d.Nodes {
				if n.Network == id && !n.Revoked {
					v.Devices = append(v.Devices, n)
					if n.ID != g.NodeID {
						v.Sources = append(v.Sources, n)
					}
				}
			}
			sortNodes := func(ns []core.Node) {
				sort.Slice(ns, func(i, j int) bool {
					if ns[i].Name == ns[j].Name {
						return ns[i].ID < ns[j].ID
					}
					return ns[i].Name < ns[j].Name
				})
			}
			sortNodes(v.Devices)
			sortNodes(v.Sources)
		}
		for _, rule := range p.Rules {
			a, aok := d.Nodes[rule.Source]
			b, bok := d.Nodes[rule.Destination]
			if rule.Protocol != "tcp" || !aok || !bok || a.Revoked || b.Revoked || a.Network != id || b.Network != id || (!u.Admin() && a.Owner != u.Username) {
				continue
			}
			addr, err := netip.ParseAddr(b.IP)
			if err != nil || !addr.Is4() || rule.Port < 1 || rule.Port > 65535 {
				continue
			}
			grant := remoteGrant{Source: a, Destination: b, Port: rule.Port, Service: remoteServiceName(rule.Port), Endpoint: netip.AddrPortFrom(addr, uint16(rule.Port)).String()}
			if rule.Port == 22 {
				// Numeric, parsed registry address only. No names, usernames,
				// credentials or user-controlled shell fragments.
				grant.Command = fmt.Sprintf("ssh -o StrictHostKeyChecking=yes -p %d %s", rule.Port, addr)
			}
			v.Grants = append(v.Grants, grant)
		}
	}
	if v.Network.ID != "" && !p.Restricted {
		g := d.Gateways[id]
		if core.GatewayEligible(d, id) {
			v.LAN, v.LAN6 = g.Subnet, g.Subnet6
		}
		for _, n := range d.Nodes {
			if n.Network != id || n.Revoked || (!u.Admin() && n.Owner != u.Username) {
				continue
			}
			addr, err := netip.ParseAddr(n.IP)
			if err != nil || !addr.Is4() {
				continue
			}
			v.StandardTargets = append(v.StandardTargets, remoteTarget{
				Name: n.Name, IP: addr.String(),
				SSH: fmt.Sprintf("ssh -o StrictHostKeyChecking=yes %s", addr),
				RDP: netip.AddrPortFrom(addr, 3389).String(), VNC: netip.AddrPortFrom(addr, 5900).String(),
			})
		}
		sort.Slice(v.StandardTargets, func(i, j int) bool {
			if v.StandardTargets[i].Name == v.StandardTargets[j].Name {
				return v.StandardTargets[i].IP < v.StandardTargets[j].IP
			}
			return v.StandardTargets[i].Name < v.StandardTargets[j].Name
		})
		first, last, pager := paginate(r, len(v.StandardTargets), 25)
		v.StandardTargets = v.StandardTargets[first:last]
		v.TargetPager = pager
	}
	if r.URL.Query().Get("saved") == "remote" && status == http.StatusOK {
		v.Notice = "Permission saved. Wait for the gateway to report the current policy, then test from the source device."
	}
	renderHTML(w, "remote-access.html", v, status)
}
