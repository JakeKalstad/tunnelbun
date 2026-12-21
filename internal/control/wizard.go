package control

import (
	"net/http"
	"net/url"
	"time"
	"tunnelbun/internal/core"
)

type wizardStep struct {
	ID, Label, State, URL string
	Current               bool
	Number                int
}

type overviewWizard struct {
	Network                             core.Network
	Steps                               []wizardStep
	Current, Title, Detail, Action, URL string
	Readiness                           readiness
	Clients                             int
	Access, Handshake, DNS              bool
}

func gatewayStep(r *http.Request, v setupView, preserve bool) string {
	q := r.URL.Query()
	if preserve {
		return "routing"
	}
	if r.Method == "POST" {
		return "host"
	}
	if q.Has("endpoint") || q.Has("name") {
		return "host"
	}
	if q.Has("candidate") || q.Has("suggest_lan") {
		return "routing"
	}
	if q.Has("lan") || q.Get("saved") == "gateway" && v.Gateway.NodeID != "" {
		return "apply"
	}
	switch q.Get("step") {
	case "host", "routing", "apply", "verify", "devices":
		return q.Get("step")
	}
	if v.Readiness.DNSNeedsRepair {
		return "verify"
	}
	if v.Readiness.Ready {
		return "devices"
	}
	if v.Gateway.NodeID != "" {
		return "apply"
	}
	if len(v.Candidates) > 0 {
		return "routing"
	}
	return "host"
}

func gatewaySteps(v setupView) []wizardStep {
	steps := []wizardStep{{ID: "host", Label: "Gateway host"}, {ID: "routing", Label: "Routing & DNS"}, {ID: "apply", Label: "Apply"}, {ID: "verify", Label: "Verify"}, {ID: "devices", Label: "Devices"}}
	done := []bool{len(v.Candidates) > 0, v.Readiness.Configured, v.Readiness.Ready, v.Readiness.Ready, false}
	for i := range steps {
		x := &steps[i]
		x.Number = i + 1
		x.Current = x.ID == v.Step
		x.URL = "/networks/" + v.Network.ID + "/setup?step=" + x.ID
		if x.Current {
			x.State = "Current"
		} else if done[i] {
			x.State = "Complete"
		} else {
			x.State = "Pending"
		}
	}
	return steps
}

func (s *Server) overviewSetup(r *http.Request, d core.Data) overviewWizard {
	v := overviewWizard{}
	if len(d.Networks) == 0 {
		v.Current = "network"
		v.Title = "Create your first network"
		v.Detail = "Choose a name and let Tunnelbun allocate private IPv4 and IPv6 addresses."
		v.Action = "Create network"
		v.URL = "/networks?create=1"
	} else {
		v.Network = d.Networks[0]

		for _, n := range d.Networks {
			if n.ID == r.URL.Query().Get("network") {
				v.Network = n
				break
			}
		}
		id := v.Network.ID
		g := d.Gateways[id]
		v.Readiness = s.readiness(d, v.Network)
		v.DNS = g.DNS
		for _, u := range s.idp.Store.Snapshot().Users {
			if !u.Disabled && !u.Admin() && allowed(u.User, id) {
				v.Access = true
				break
			}
		}
		for _, n := range d.Nodes {
			if !n.Revoked && n.Network == id && n.ID != g.NodeID {
				v.Clients++
			}
		}
		for _, p := range v.Readiness.Health.Peers {
			if n, ok := d.Nodes[p.ID]; ok && !n.Revoked && n.Network == id && p.Latest > 0 && time.Since(time.Unix(p.Latest, 0)) < 3*time.Minute {
				v.Handshake = true
				break
			}
		}
		switch {
		case !v.Readiness.Ready:
			v.Current = "gateway"
		case v.Clients == 0:
			v.Current = "devices"
		default:
			v.Current = "verify"
		}
		switch r.URL.Query().Get("step") {
		case "network", "access", "gateway", "devices", "verify":
			v.Current = r.URL.Query().Get("step")
		}
		switch v.Current {
		case "network":
			v.Title = "Choose your network"
			v.Detail = "Manage the address ranges and settings for " + v.Network.Label() + "."
			v.Action = "Manage network"
			v.URL = "/networks/" + id
		case "access":
			v.Title = "Give someone access"
			v.Detail = "Invite another person to this network. Optional if you are connecting your own devices."
			v.Action = "Invite someone"
			v.URL = "/onboarding?network=" + id
		case "gateway":
			v.Title = v.Readiness.Title
			v.Detail = v.Readiness.Detail
			v.Action = "Open gateway wizard"
			v.URL = "/networks/" + id + "/setup"
			if v.Readiness.DNSNeedsRepair {
				v.Action = "Repair DNS"
				v.URL = "/networks/" + id + "/setup?step=verify"
			}
		case "devices":
			v.Title = "Connect a device"
			v.Detail = "Choose the platform and create a private connection."
			v.Action = "Connect device"
			v.URL = "/connect?network=" + id
		case "verify":
			v.Title = "Verify your connection"
			v.Detail = "Check recent peer handshakes and transfer counters."
			v.Action = "View devices"
			v.URL = "/devices?network=" + id
			if v.Readiness.Ready && v.Handshake {
				v.Title = "Recent connection verified"
				v.Detail = "Gateway readiness and a recent peer handshake were reported. Check DNS separately if enabled."
			}
			if !v.Readiness.Ready {
				v.Detail = v.Readiness.Detail
				v.Action = "Check gateway"
				v.URL = "/networks/" + id + "/setup?step=verify"
			}
		}
	}
	v.Steps = []wizardStep{{ID: "network", Label: "Network"}, {ID: "access", Label: "Access"}, {ID: "gateway", Label: "Gateway"}, {ID: "devices", Label: "Devices"}, {ID: "verify", Label: "Verify"}}
	complete := []bool{v.Network.ID != "", v.Access, v.Readiness.Ready, v.Clients > 0, v.Readiness.Ready && v.Handshake}
	for i := range v.Steps {
		x := &v.Steps[i]
		x.Number = i + 1
		x.Current = x.ID == v.Current
		x.State = "Pending"
		if complete[i] {
			x.State = "Complete"
		}
		if x.ID == "access" && !v.Access {
			x.State = "Optional"
		}
		if x.Current {
			x.State = "Current"
		}
		if v.Network.ID != "" {
			x.URL = "/?network=" + url.QueryEscape(v.Network.ID) + "&step=" + x.ID
		} else if i == 0 {
			x.URL = v.URL
		}
	}
	return v
}

// Navigation does not change host state; generated scripts are never executed by the controller.
func (v *clusterView) prepareWizard(q url.Values) {
	v.Step = "host"
	if v.SelectedHost.ID != "" {
		v.Step = "preflight"
		if v.Local {
			v.Step = "configure"
		}
		switch q.Get("step") {
		case "preflight", "inventory", "configure":
			v.Step = q.Get("step")
		}
		if q.Get("suggest") == "1" || q.Get("generate") == "1" || q.Has("name") {
			v.Step = "configure"
		}
		if v.Script != "" {
			v.Step = "apply"
		}
		// Retain a proposed configuration while moving back from the generated script.
		draft := url.Values{"host": {v.Host}, "step": {"configure"}, "name": {v.Name}, "servers": {v.Servers}, "agents": {v.Agents}, "port": {v.Port}, "pods": {v.Pods}, "services": {v.Services}, "docker": {v.Docker}, "oidc_client": {v.OIDCClient}, "oidc_alias": {v.OIDCAlias}}
		if v.Network != "" {
			draft.Set("network", v.Network)
		}
		v.ConfigureURL = "/clusters?" + draft.Encode()
		draft.Set("generate", "1")
		draft.Set("download", "1")
		v.ScriptURL = "/clusters?" + draft.Encode()
	}
	v.Steps = []wizardStep{{ID: "host", Label: "Host"}, {ID: "preflight", Label: "Prerequisites"}, {ID: "inventory", Label: "Inventory"}, {ID: "configure", Label: "Configure"}, {ID: "apply", Label: "Apply"}}
	if v.Local {
		v.Steps = []wizardStep{{ID: "host", Label: "Host"}, {ID: "configure", Label: "Configure"}, {ID: "apply", Label: "Create"}}
	}
	for i := range v.Steps {
		x := &v.Steps[i]
		x.Number = i + 1
		x.Current = x.ID == v.Step
		x.State = "Pending"
		if x.Current {
			x.State = "Current"
		}
		if i == 0 {
			x.URL = "/clusters"
			if v.Network != "" {
				x.URL += "?network=" + url.QueryEscape(v.Network)
			}
		} else if v.SelectedHost.ID != "" && x.ID != "apply" {
			x.URL = "/clusters?host=" + url.QueryEscape(v.Host) + "&step=" + x.ID
			if x.ID == "configure" {
				x.URL = v.ConfigureURL
			} else if v.Network != "" {
				x.URL += "&network=" + url.QueryEscape(v.Network)
			}
		}
	}
}
