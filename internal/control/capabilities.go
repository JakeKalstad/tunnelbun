package control

import (
	"net/http"
	"net/url"
	"tunnelbun/internal/core"
)

type capability struct {
	ID, Name, State, Tone, Detail, Action, URL string
}
type capabilitiesView struct {
	Layout
	Network  core.Network
	Networks []core.Network
	Items    []capability
	Selected capability
	Steps    []wizardStep
	Stage    string
	DNSGuide dnsGuide
}

// Distinguish configuration from fresh evidence. The controller does not inspect
// remote systemd services or execute administrator commands.
func (s *Server) capabilities(r *http.Request, d core.Data) capabilitiesView {
	v := capabilitiesView{Networks: d.Networks}
	w := s.overviewSetup(r, d)
	v.Network = w.Network
	g := d.Gateways[v.Network.ID]
	h := w.Readiness.Health
	q := url.QueryEscape(v.Network.ID)
	setup := "/networks/" + q + "/setup"
	v.DNSGuide = makeDNSGuide(d, v.Network, h)
	netcap := capability{"network", "Private networking", "Not configured", "neutral", "Choose a gateway and enrol a device.", "Configure gateway", setup}
	if v.Network.ID == "" {
		netcap.URL = "/networks?create=1"
		netcap.Action = "Create network"
	} else if w.Readiness.Configured {
		netcap.State = "Awaiting verification"
		netcap.Tone = "warn"
		netcap.Detail = w.Readiness.Detail
		netcap.URL = setup + "?step=verify"
		netcap.Action = "Verify gateway"
		if !h.Observed.IsZero() && h.Revision == core.GatewayPolicyRevision(d, v.Network.ID) && (!d.AccessPolicies[v.Network.ID].Restricted || h.AccessPolicyVersion == 1) && h.Tunnel && h.Firewall && h.Forward4 && h.Forward6 {
			netcap.State = "Locally ready"
			netcap.Tone = "good"
			netcap.Detail = "Tunnel, forwarding and firewall reported ready; peer connectivity is separate."
			netcap.Action = "Manage gateway"
			if w.Handshake {
				netcap.State = "Recent peer verified"
				netcap.Detail = "Local gateway checks and a recent peer handshake were reported."
			}
		} else if !h.Observed.IsZero() {
			netcap.State = "Needs attention"
		}
	}
	dns := capability{"dns", "DNS protection", "Not enabled", "neutral", "Optional filtering for clients using the gateway resolver.", "Configure DNS", setup + "?step=routing"}
	if v.Network.ID == "" {
		dns.URL = "/networks?create=1"
	} else if g.DNS {
		dns.State = "Awaiting verification"
		dns.Tone = "warn"
		dns.Detail = "Configured, but no current gateway DNS health report."
		dns.Action = "Verify DNS"
		dns.URL = "/dns?network=" + q
		if !h.Observed.IsZero() && h.Revision == core.GatewayPolicyRevision(d, v.Network.ID) {
			if v.DNSGuide.Verified {
				dns.State = "Resolver responding"
				dns.Tone = "good"
				dns.Detail = "Both overlay DNS health probes passed. Client DNS use is not yet proven."
				dns.Action = "View activity"
			} else {
				dns.State = "Needs repair"
				dns.Detail = "One or more gateway DNS probes failed. Follow the DNS-only setup and repair steps."
				dns.Action = "Repair DNS"
				dns.URL = "/capabilities?network=" + q + "&capability=dns&step=apply"
			}
		}
	}
	relay := capability{"relay", "RTC relay", "Not configured", "neutral", "Optional private STUN/TURN for voice, video and messaging.", "Set up relay", "/relay?step=configure"}
	if s.settings.TURN != nil {
		relay.State = "Configured · unverified"
		relay.Tone = "warn"
		relay.Detail = "Relay endpoint loaded: " + s.turnEndpoint() + ". Verify STUN and a relay-only call."
		relay.Action = "Verify relay"
		relay.URL = "/relay?step=verify"
	}
	infra := capability{"clusters", "Kubernetes", "No recent inventory", "neutral", "Optional cluster hosting; no recent report for this gateway.", "Choose host", "/clusters"}
	if g.NodeID != "" {
		infra.URL = "/clusters?host=" + url.QueryEscape(g.NodeID) + "&step=preflight"
		infra.Action = "Check prerequisites"
		i := s.store.Infrastructure(g.NodeID)
		if !i.Observed.IsZero() {
			infra.State = "Prerequisites incomplete"
			infra.Tone = "warn"
			infra.Detail = "A recent host report is available. Check tools and Docker readiness."
			if i.DockerReady && i.K3d != "" && i.Kubectl != "" && i.Error == "" {
				infra.State = "Host reported ready"
				infra.Tone = "good"
				infra.Detail = "Docker and Kubernetes tools reported available; inspect cluster readiness separately."
				infra.Action = "View inventory"
				infra.URL = "/clusters?host=" + url.QueryEscape(g.NodeID) + "&step=inventory"
			}
		}
	}
	v.Items = []capability{netcap, dns, relay, infra}
	v.Selected = netcap
	for _, item := range v.Items {
		if item.ID == r.URL.Query().Get("capability") {
			v.Selected = item
		}
	}
	v.Stage = r.URL.Query().Get("step")
	if v.Stage != "configure" && v.Stage != "apply" && v.Stage != "verify" {
		v.Stage = "configure"
		if v.Selected.Tone != "neutral" {
			v.Stage = "verify"
		}
		if v.Selected.State == "Needs repair" {
			v.Stage = "apply"
		}
	}
	for i, stage := range []string{"configure", "apply", "verify"} {
		v.Steps = append(v.Steps, wizardStep{ID: stage, Label: []string{"Configure", "Apply locally", "Verify"}[i], Number: i + 1, Current: v.Stage == stage, State: "", URL: "/capabilities?network=" + q + "&capability=" + v.Selected.ID + "&step=" + stage})
	}
	return v
}
func (s *Server) capabilitiesPage(w http.ResponseWriter, r *http.Request) {
	l := s.layout(r, "Gateway capabilities", "capabilities")
	if l.User == "" {
		http.Redirect(w, r, "/login", 303)
		return
	}
	if !l.Admin {
		fail(w, 403)
		return
	}
	v := s.capabilities(r, s.store.Snapshot())
	v.Layout = l
	renderHTML(w, "capabilities.html", v, 200)
}
