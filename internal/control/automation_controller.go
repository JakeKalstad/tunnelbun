package control

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"errors"
	"tunnelbun/internal/agent"
	"tunnelbun/internal/core"
	"tunnelbun/internal/dnsfilter"
	"tunnelbun/internal/identity"
)

// A controller key is deliberately distinct from pre-existing network operator
// keys. The catalog is the sole discovery and argument-validation authority.
func controllerTools(write bool) []automationTool {
	out := []automationTool{
		autoTool("list_networks", "List all controller networks and reported readiness."),
		autoTool("network_devices", "List devices and fresh reported health in the named network.", "network"),
		autoTool("dns_metrics", "Read fresh DNS aggregate and recent observations; disabled under ZDR.", "network"),
		autoTool("network_discovery", "Read reported LAN discovery for a network.", "network"),
		autoTool("list_account_invitations", "List account invitations without redeemable tokens."),
		autoTool("network_policy", "Read DNS, gateway and access policy for the named network.", "network"),
		autoTool("compute_inventory", "List registered cluster connections, managed applications and tracked Private AI workspaces; observations may be stale."),
		autoTool("execution_inventory", "List execution hosts and workload desired/reported state; never returns credentials."),
		autoTool("identity_inventory", "List users, groups, and OIDC client metadata without credentials."),
		autoTool("application_catalogue", "List built-in application templates and resource defaults."),
		autoTool("controller_audit", "Read bounded recent controller network audit events; limit 1–100.", "limit"),
	}
	if write {
		out = append(out,
			autoTool("create_network", "Create a network with explicit IPv4 and optional IPv6 prefix.", "network", "name", "description", "prefix", "prefix6"),
			autoTool("update_network", "Update a network; confirm its exact ID.", "network", "name", "description", "prefix", "prefix6", "confirm"),
			autoTool("delete_network", "Retire an empty network; confirm exact ID. Cannot delete this key's anchor.", "network", "confirm"),
			autoTool("create_device_invite", "Issue one-time managed-device enrollment token. Treat the result as a credential.", "network", "confirm"),
			autoTool("remove_network_device", "Revoke a device in the selected network; confirm exact device ID.", "network", "id", "confirm"),
			autoTool("configure_gateway", "Configure a managed gateway using the same LAN validation as UI. dns/discovery are true or false strings.", "network", "node", "subnet", "subnet6", "dns", "discovery", "confirm"),
			autoTool("configure_endpoint", "Set managed device's numeric IP:UDP endpoint.", "network", "node", "endpoint", "confirm"),
			autoTool("replace_network_dns", "Replace domain lists; whitespace-separated strings.", "network", "block", "allow", "confirm"),
			autoTool("set_network_restriction", "Explicitly enable or disable restricted network policy; confirm exact network ID.", "network", "restricted", "confirm"),
			autoTool("change_access_rule", "Add/remove a directional TCP/UDP permission; action add or remove.", "network", "source", "destination", "protocol", "port", "action", "confirm"),
			autoTool("create_account_invitation", "Issue a single-use account invitation to a network. ttl is 1h, 24h or 7d. The URL is a credential.", "network", "recipient", "ttl", "confirm"),
			autoTool("revoke_account_invitation", "Revoke a pending invitation by exact ID.", "id", "confirm"),
			autoTool("publish_application", "Publish a ready app privately to whitespace-separated enrolled device IDs. Uses the existing mesh and retention policy.", "connector", "name", "uid", "mesh_port", "devices", "confirm"),
			autoTool("unpublish_application", "Remove private publication by exact name and UID.", "connector", "name", "uid", "confirm"),
			autoTool("register_cluster", "Register a pairing-capable connector. Local pairing approval is still required.", "name"),
			autoTool("revoke_cluster", "Revoke connector registration (does not delete Kubernetes resources).", "connector", "confirm"),
			autoTool("register_execution_host", "Register an execution host; returns one-time credential for local installation.", "name"),
			autoTool("revoke_execution_host", "Revoke execution host; local stop must be verified.", "host", "confirm"),
			autoTool("set_workload_state", "Request running or stopped for an exact workload generation.", "host", "name", "generation", "desired", "confirm"),
			autoTool("create_application", "Queue a validated catalogue or custom application. Never send secret values; use local Secret reference. All resource values are strings.", "connector", "name", "preset", "image", "port", "replicas", "cpu", "memory", "storage", "gpu", "uid", "secret", "credential_mode", "env", "command", "args"),
			autoTool("scale_application", "Queue scale with exact application UID and name confirmation.", "connector", "name", "uid", "replicas", "confirm"),
			autoTool("update_application_image", "Queue image change using explicit tag or digest and exact application UID.", "connector", "name", "uid", "image", "confirm"),
			autoTool("restart_application", "Queue restart with exact application UID.", "connector", "name", "uid", "confirm"),
			autoTool("delete_application", "Queue deletion of a managed application with exact UID and name confirmation.", "connector", "name", "uid", "confirm"),
			autoTool("stop_ai_workspace", "Queue stop of a tracked AI workspace.", "connector", "namespace", "confirm"),
			autoTool("resume_ai_workspace", "Queue resume of a paused standard AI workspace; blocked by ZDR.", "connector", "namespace", "confirm"),
			autoTool("forget_ai_workspace", "Remove tracking only, not cluster resources.", "connector", "namespace", "confirm"),
		)
	}
	return out
}
func knownControllerTool(name string) bool {
	for _, t := range controllerTools(true) {
		if t.Name == name {
			return true
		}
	}
	return false
}
func validAutomationArguments(schema map[string]any, args map[string]string) bool {
	props, ok := schema["properties"].(map[string]any)
	if !ok {
		return false
	}
	if len(args) != len(props) {
		return false
	}
	for k := range args {
		if _, ok := props[k]; !ok {
			return false
		}
	}
	return true
}
func confirmed(args map[string]string, field string) bool {
	return args[field] != "" && args[field] == args["confirm"]
}
func boolArg(s string) (bool, error) {
	if s == "true" {
		return true, nil
	}
	if s == "false" {
		return false, nil
	}
	return false, core.ErrInvalid
}
func (s *Server) executeControllerAutomation(k core.AutomationKey, name string, a map[string]string) (any, error) {
	if !k.ControllerScope() {
		return nil, core.ErrDenied
	}
	if k.Scope != "controller" {
		found := false
		for _, t := range controllerTools(false) {
			if t.Name == name {
				found = true
			}
		}
		if !found {
			return nil, core.ErrDenied
		}
	}
	actor := k.Owner + " / key " + k.ID
	d := s.store.Snapshot()
	net := a["network"]
	if net != "" && name != "create_network" && !s.networkExists(net) {
		return nil, core.ErrInvalid
	}
	saved := func(e error) (any, error) { return map[string]bool{"saved": e == nil}, e }
	switch name {
	case "list_networks":
		out := []map[string]any{}
		for _, n := range d.Networks {
			r := s.readiness(d, n)
			out = append(out, map[string]any{"network": n, "ready": r.Ready, "status": r.Title, "detail": r.Detail})
		}
		return out, nil
	case "network_devices":
		if net == "" {
			return nil, core.ErrInvalid
		}
		out := []map[string]any{}
		for _, n := range d.Nodes {
			if n.Network == net && !n.Revoked {
				h := s.store.Health(n.ID)
				out = append(out, map[string]any{"id": n.ID, "name": n.Name, "owner": n.Owner, "ip": n.IP, "ip6": n.IP6, "static": n.Static, "endpoint": n.Endpoint, "last_seen": n.LastSeen, "health": h, "fresh": !h.Observed.IsZero()})
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i]["id"].(string) < out[j]["id"].(string) })
		return out, nil
	case "dns_metrics":
		if net == "" {
			return nil, core.ErrInvalid
		}
		if s.settings.ZeroDataRetention {
			return nil, core.ErrDenied
		}
		return s.store.DNSReport(net), nil
	case "network_discovery":
		if net == "" {
			return nil, core.ErrInvalid
		}
		return s.store.Discovery(net), nil
	case "list_account_invitations":
		return s.idp.Store.Invitations(), nil
	case "network_policy":
		if net == "" {
			return nil, core.ErrInvalid
		}
		return map[string]any{"dns": d.DNSPolicies[net], "access": d.AccessPolicies[net], "gateway": d.Gateways[net]}, nil
	case "compute_inventory":
		return s.automationCompute(d), nil
	case "execution_inventory":
		out := []map[string]any{}
		for id, h := range d.ExecutionHosts {
			if strings.HasPrefix(h.Name, "kube-") {
				continue
			}
			for name, w := range h.Workloads {
				if h.Revoked || time.Since(w.Observed) > time.Minute {
					w.State = "unknown"
					w.GPUStats = core.GPUStats{}
					w.Retention = ""
					w.ZDRControls = ""
					h.Workloads[name] = w
				}
			}
			out = append(out, map[string]any{"id": id, "name": h.Name, "revoked": h.Revoked, "seen": h.Seen, "workloads": h.Workloads})
		}
		sort.Slice(out, func(i, j int) bool { return out[i]["id"].(string) < out[j]["id"].(string) })
		return out, nil
	case "identity_inventory":
		v := s.idp.Store.Snapshot()
		return map[string]any{"users": v.Users, "groups": v.Groups, "clients": v.Clients}, nil
	case "application_catalogue":
		return appPresets, nil
	case "controller_audit":
		limit, e := strconv.Atoi(a["limit"])
		if e != nil || limit < 1 || limit > 100 {
			return nil, core.ErrInvalid
		}
		start := len(d.Audit) - limit
		if start < 0 {
			start = 0
		}
		return d.Audit[start:], nil
	case "create_network", "update_network":
		n := core.Network{ID: net, Name: a["name"], Description: a["description"], Prefix: a["prefix"], Prefix6: a["prefix6"]}
		if name == "create_network" {
			return saved(s.store.CreateNetwork(n, actor))
		}
		if !confirmed(a, "network") {
			return nil, core.ErrInvalid
		}
		return saved(s.store.UpdateNetwork(n, actor))
	case "delete_network":
		if !confirmed(a, "network") || net == k.Network {
			return nil, core.ErrInvalid
		}
		s.onboardMu.Lock()
		defer s.onboardMu.Unlock()
		s.devices.mu.Lock()
		defer s.devices.mu.Unlock()
		e := s.retireNetwork(net, k.Owner)
		if e == nil {
			for id, r := range s.devices.requests {
				if r.Request.Network == net {
					delete(s.devices.requests, id)
				}
			}
		}
		return saved(e)
	case "create_device_invite":
		if !confirmed(a, "network") {
			return nil, core.ErrInvalid
		}
		// The owner is an actual account, not the audit actor annotation.
		token, e := s.store.NewInvite(net, k.Owner)
		if e != nil {
			return nil, e
		}
		return map[string]string{"token": token, "network": net}, nil
	case "remove_network_device":
		n, ok := d.Nodes[a["id"]]
		if !confirmed(a, "id") || !ok || n.Network != net {
			return nil, core.ErrDenied
		}
		return saved(s.store.Revoke(n.ID, actor))
	case "configure_gateway":
		if !confirmed(a, "network") {
			return nil, core.ErrInvalid
		}
		dns, e := boolArg(a["dns"])
		if e != nil {
			return nil, e
		}
		discovery, e := boolArg(a["discovery"])
		if e != nil {
			return nil, e
		}
		v4, v6 := strings.TrimSpace(a["subnet"]), strings.TrimSpace(a["subnet6"])
		h := s.store.Health(a["node"])
		if len(h.LAN) > 0 && (v4 != "" || v6 != "") && (v4 == "" || core.ValidSubnet(v4)) && (v6 == "" || core.ValidSubnet6(v6)) {
			if _, e = agent.ResolveLAN(h.LAN, v4, v6); e != nil {
				return nil, core.ErrInvalid
			}
		}
		return saved(s.store.SetGatewayDual(net, a["node"], v4, v6, actor, dns, discovery))
	case "configure_endpoint":
		if !confirmed(a, "node") {
			return nil, core.ErrInvalid
		}
		return saved(s.store.SetEndpoint(net, a["node"], a["endpoint"], actor))
	case "replace_network_dns":
		if !confirmed(a, "network") {
			return nil, core.ErrInvalid
		}
		block, e := dnsfilter.ParseDomains(a["block"])
		if e != nil {
			return nil, core.ErrInvalid
		}
		allow, e := dnsfilter.ParseDomains(a["allow"])
		if e != nil {
			return nil, core.ErrInvalid
		}
		return saved(s.store.SetDNSPolicy(net, actor, core.DNSPolicy{Block: block, Allow: allow}))
	case "set_network_restriction":
		if !confirmed(a, "network") {
			return nil, core.ErrInvalid
		}
		v, e := boolArg(a["restricted"])
		if e != nil {
			return nil, e
		}
		p := d.AccessPolicies[net]
		if p.Restricted == v {
			return saved(nil)
		}
		if !v {
			p = core.AccessPolicy{}
		} else {
			p.Restricted = true
		}
		return saved(s.store.SetAccessPolicy(net, actor, p))
	case "change_access_rule":
		port, e := strconv.Atoi(a["port"])
		if !confirmed(a, "network") || e != nil || port < 1 || port > 65535 || (a["action"] != "add" && a["action"] != "remove") {
			return nil, core.ErrInvalid
		}
		return saved(s.store.ChangeAccessRule(net, actor, core.AccessRule{Source: a["source"], Destination: a["destination"], Protocol: a["protocol"], Port: port}, a["action"] == "add"))
	case "create_account_invitation":
		if !confirmed(a, "network") {
			return nil, core.ErrInvalid
		}
		ttl, ok := map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour}[a["ttl"]]
		if !ok {
			return nil, core.ErrInvalid
		}
		s.onboardMu.Lock()
		defer s.onboardMu.Unlock()
		raw, e := s.idp.Store.CreateInvitation(k.Owner, net, a["recipient"], ttl)
		if errors.Is(e, identity.ErrInvalid) {
			return nil, core.ErrInvalid
		}
		if errors.Is(e, identity.ErrConflict) {
			return nil, core.ErrConflict
		}
		if e != nil {
			return nil, e
		}
		return map[string]string{"id": core.Hash(raw), "url": s.idp.Issuer + "/join/" + raw}, nil
	case "revoke_account_invitation":
		if !confirmed(a, "id") {
			return nil, core.ErrInvalid
		}
		e := s.idp.Store.RevokeInvitation(k.Owner, a["id"])
		if errors.Is(e, identity.ErrInvitation) {
			return nil, core.ErrConflict
		}
		return saved(e)
	case "publish_application", "unpublish_application":
		if !confirmed(a, "name") || a["uid"] == "" {
			return nil, core.ErrInvalid
		}
		f := url.Values{}
		for key, val := range a {
			f.Set(key, val)
		}
		f["device"] = strings.Fields(a["devices"])
		action := "publish"
		if name == "unpublish_application" {
			action = "unpublish"
		}
		return s.changeApplicationMesh(actor, a["connector"], action, f)
	case "register_cluster":
		n := a["name"]
		if !appLabel.MatchString(n) || len(n) > 55 {
			return nil, core.ErrInvalid
		}
		h, _, e := s.store.RegisterPairableCluster("kube-"+n, actor)
		if e != nil {
			return nil, e
		}
		return map[string]any{"id": h.ID, "name": n, "pairing_required": true, "setup_url": s.idp.Issuer + "/applications?connector=" + url.QueryEscape(h.ID)}, nil
	case "register_execution_host":
		if strings.HasPrefix(strings.TrimSpace(a["name"]), "kube-") {
			return nil, core.ErrInvalid
		}
		h, token, e := s.store.RegisterExecutionHost(a["name"], actor)
		if e != nil {
			return nil, e
		}
		return map[string]string{"id": h.ID, "token": token}, nil
	case "revoke_cluster", "revoke_execution_host":
		field := "host"
		if name == "revoke_cluster" {
			field = "connector"
		}
		id := a[field]
		h, ok := d.ExecutionHosts[id]
		if !confirmed(a, field) || !ok || strings.HasPrefix(h.Name, "kube-") != (name == "revoke_cluster") {
			return nil, core.ErrDenied
		}
		if e := s.store.RevokeExecutionHost(id, actor); e != nil {
			return nil, e
		}
		if name == "revoke_cluster" {
			s.apps.mu.Lock()
			delete(s.apps.connectors, id)
			s.apps.mu.Unlock()
		}
		return saved(nil)
	case "set_workload_state":
		h, ok := d.ExecutionHosts[a["host"]]
		if !confirmed(a, "name") || !ok || strings.HasPrefix(h.Name, "kube-") {
			return nil, core.ErrDenied
		}
		if s.settings.ZeroDataRetention && a["desired"] == "running" {
			return nil, core.ErrDenied
		}
		return saved(s.store.SetWorkloadDesired(a["host"], a["name"], a["generation"], a["desired"], actor))
	case "create_application", "scale_application", "update_application_image", "restart_application", "delete_application":
		action := map[string]string{"create_application": "create", "scale_application": "scale", "update_application_image": "image", "restart_application": "restart", "delete_application": "delete"}[name]
		if action != "create" && !confirmed(a, "name") {
			return nil, core.ErrInvalid
		}
		f := url.Values{}
		for key, val := range a {
			f.Set(key, val)
		}
		return s.queueApplication(a["connector"], action, actor, f)
	case "stop_ai_workspace", "resume_ai_workspace", "forget_ai_workspace":
		if !confirmed(a, "namespace") {
			return nil, core.ErrInvalid
		}
		return s.changeAIWorkspace(a["connector"], a["namespace"], strings.TrimSuffix(name, "_ai_workspace"), actor, a["confirm"])
	}
	return nil, fmt.Errorf("%w: unknown controller operation", core.ErrInvalid)
}
func (s *Server) automationCompute(d core.Data) any {
	s.apps.mu.Lock()
	defer s.apps.mu.Unlock()
	out := []map[string]any{}
	for id, h := range d.ExecutionHosts {
		if !strings.HasPrefix(h.Name, "kube-") {
			continue
		}
		c := s.apps.expire(s.apps.connectors[id], time.Now())
		fresh := c.Fresh && c.Healthy && !h.Revoked
		apps := []map[string]any{}
		if fresh {
			for _, a := range c.Apps {
				item := map[string]any{"name": a.Name, "uid": a.UID, "preset": a.Preset, "image": a.Image, "replicas": a.Replicas, "ready": a.Ready, "port": a.Port, "storage_gib": a.Storage}
				if p, ok := c.Publications[a.Name]; ok && !s.settings.ZeroDataRetention && p.UID == a.UID {
					item["publication"] = map[string]any{"dns": p.DNS, "ip": p.IP, "port": p.Port, "devices": p.Devices, "ready": c.MeshReady[p.ID] && time.Since(c.Seen) < meshLeaseSeconds*time.Second && meshApp(c, p) && len(meshAllowed(d, p)) > 0}
				}
				apps = append(apps, item)
			}
		}
		workspaces := []map[string]any{}
		for _, ns := range h.AIWorkspaces {
			w := c.AIWatches[ns]
			phase, mode := "unknown", ""
			if fresh && w.Fresh() {
				phase = w.Status.Phase
				mode = w.Status.Mode
			}
			workspaces = append(workspaces, map[string]any{"namespace": ns, "model": h.AIPlans[ns].Model, "phase": phase, "mode": mode})
		}
		item := map[string]any{"id": id, "name": strings.TrimPrefix(h.Name, "kube-"), "revoked": h.Revoked, "fresh": fresh, "healthy": fresh, "pairing_pending": s.store.ClusterPairPending(id), "setup_phase": h.ClusterSetup.Phase, "setup_status": h.ClusterSetup.Status, "applications": apps, "workspaces": workspaces, "operation_pending": c.Job != nil, "ai_operation_pending": c.AIJob != nil, "last_result": c.LastResult, "ai_last_result": c.AILastResult}
		if fresh {
			item["cluster"] = c.Cluster
			item["namespace"] = c.Namespace
			item["cluster_uid"] = c.Diagnostic.ClusterUID
			if n, ok := meshNode(d, c.MeshNode, c.MeshIP); ok {
				item["device_id"] = n.ID
				item["network"] = n.Network
			}
		}
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["id"].(string) < out[j]["id"].(string) })
	return map[string]any{"connectors": out, "zdr": s.settings.ZeroDataRetention}
}
