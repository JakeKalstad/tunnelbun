package control

import (
	"errors"
	"log"
	"net/http"
	"net/netip"
	"tunnelbun/internal/core"
)

func (s *Server) healthAPI(w http.ResponseWriter, r *http.Request) {
	token := bearer(r)
	if token == "" {
		fail(w, 401)
		return
	}
	var h core.Health
	if !decode(r, &h) {
		fail(w, 400)
		return
	}
	if e := s.reconcileAccess(); e != nil {
		apiError(w, e)
		return
	}
	if e := s.store.ReportHealth(r.PathValue("id"), token, h); e != nil {
		apiError(w, e)
		return
	}
	writeJSON(w, map[string]bool{"OK": true})
}

type readiness struct {
	Network           core.Network
	Title, Detail     string
	Configured, Ready bool
	DNSNeedsRepair    bool
	Health            core.Health
}

func (s *Server) readiness(d core.Data, n core.Network) readiness {
	v := readiness{Network: n}
	g := d.Gateways[n.ID]
	if !core.GatewayEligible(d, n.ID) {
		v.Title = "Gateway not assigned"
		v.Detail = "Enrol a Linux gateway with a reachable UDP endpoint, then assign it to this network."
		for _, node := range d.Nodes {
			if node.Network == n.ID && !node.Static && !node.Revoked {
				if node.Endpoint != "" {
					v.Title = "Gateway ready to assign"
					v.Detail = "An eligible Linux device is already enrolled. Select it in Guided setup."
					break
				}
				v.Title = "Enrolled device needs an endpoint"
				v.Detail = "A Linux device is enrolled, but has no advertised UDP endpoint. Set up a gateway with a reachable endpoint."
			}
		}
		return v
	}
	v.Configured = true
	h := s.store.Health(g.NodeID)
	v.Health = h
	if h.Observed.IsZero() {
		v.Title = "Gateway health unknown"
		v.Detail = "Gateway assigned. Start or upgrade tunnelbunctl and refresh; older agents cannot report local readiness."
		return v
	}
	if h.Revision != core.GatewayPolicyRevision(d, n.ID) || (d.AccessPolicies[n.ID].Restricted && h.AccessPolicyVersion != 1) {
		v.Title = "Gateway configuration not applied"
		v.Detail = "Run Apply on the selected gateway, then open Verify and refresh."
		return v
	}
	if ep, e := netip.ParseAddrPort(d.Nodes[g.NodeID].Endpoint); e == nil {
		for _, hint := range h.LAN {
			if hint.Address == ep.Addr().String() {
				if !core.RecommendedLANInterface(hint.Interface) {
					v.Title = "Gateway endpoint is on a virtual interface"
					v.Detail = "Repair the endpoint using the physical LAN address in Guided setup."
					return v
				}
				if h.ListenPort > 0 && int(ep.Port()) != h.ListenPort {
					v.Title = "Gateway UDP port mismatch"
					v.Detail = "Repair the advertised endpoint to match the agent listening port."
					return v
				}
			}
		}
	}
	if !h.Tunnel || !h.Firewall || !h.Forward4 || !h.Forward6 {
		v.Title = "Gateway needs configuration"
		v.Detail = "Tunnel, managed firewall or forwarding is not ready. Run Apply, then open Verify."
		if h.Error != "" {
			v.Detail += " Agent: " + h.Error
		}
		return v
	}
	if g.DNS && (!h.DNS4 || !h.DNS6) {
		v.Title = "DNS not ready"
		v.Detail = "The tunnel and forwarding are ready, but the local resolver has not passed both DNS probes. Open the DNS setup and repair steps to configure or check the resolver."
		v.DNSNeedsRepair = true
		return v
	}
	v.Ready = true
	v.Title = "Gateway locally ready"
	v.Detail = "Tunnel, firewall and forwarding reported ready. A remote handshake must still be verified."
	return v
}

func (s *Server) updateEndpoint(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.post(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !core.ValidNetworkID(id) {
		fail(w, 400)
		return
	}
	if e := s.store.SetEndpoint(id, r.PostForm.Get("node"), r.PostForm.Get("endpoint"), sess.Username); e != nil {
		msg := "Endpoint could not be saved. Check controller logs and state storage permissions."
		status := http.StatusInternalServerError
		if errors.Is(e, core.ErrInvalid) {
			msg = "Endpoint not saved: enter a valid numeric IP:UDP port for a non-revoked managed device in this network."
			status = http.StatusBadRequest
		} else {
			log.Printf("save endpoint: %v", e)
		}
		s.renderGatewaySetup(w, r, msg, status, false)
		return
	}
	http.Redirect(w, r, networkURL(id)+"/setup?saved=gateway", 303)
}
