package control

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"tunnelbun/internal/buildinfo"
	"tunnelbun/internal/core"
	"tunnelbun/internal/dnsfilter"
)

type automationWindow struct {
	until time.Time
	count int
}

// Arguments must be a JSON object containing actual strings, never null (which
// encoding/json silently converts to an empty string in map[string]string).
type stringArguments map[string]string

func (a *stringArguments) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil || raw == nil {
		return core.ErrInvalid
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		var value string
		if len(v) == 0 || v[0] != '"' || json.Unmarshal(v, &value) != nil {
			return core.ErrInvalid
		}
		out[k] = value
	}
	*a = out
	return nil
}
func jsonRequest(r *http.Request) bool {
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && typ == "application/json"
}

type automationView struct {
	Layout
	Networks       []core.Network
	Keys           []core.AutomationKey
	ServiceKeys    []core.AutomationKey
	Secret, Issuer string
}

func (s *Server) automationRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /automation", s.automationPage)
	m.HandleFunc("POST /automation", s.automationPage)
	m.HandleFunc("POST /api/v1/automation/{tool}", s.automationAPI)
	m.HandleFunc("GET /api/v1/automation/tools", func(w http.ResponseWriter, r *http.Request) {
		if !s.beginAutomation(w) {
			return
		}
		defer s.endAutomation()
		k, ok := s.automationAuth(w, r)
		if ok {
			writeJSON(w, map[string]any{"tools": automationTools(k, s.canInspectInventory(k))})
		}
	})
	m.HandleFunc("POST /mcp", s.mcp)
	m.HandleFunc("GET /mcp", func(w http.ResponseWriter, r *http.Request) { fail(w, 405) })
}
func (s *Server) automationPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" {
		s.accessMu.Lock()
		defer s.accessMu.Unlock()
	}
	sess, u, ok := s.idp.Auth(r)
	if !ok {
		s.signIn(w, r)
		return
	}
	v := automationView{Layout: s.layout(r, "AI agents & automation", "automation"), Issuer: s.idp.Issuer}
	if r.Method == "POST" {
		if !s.secure || r.TLS == nil {
			s.browserProblem(w, r, "HTTPS required", "Access keys can only be changed over the verified HTTPS controller address.", "/automation")
			return
		}
		if !s.validBrowserForm(w, r, sess) {
			return
		}
		var e error
		if r.PostForm.Get("action") == "service-create" || r.PostForm.Get("action") == "service-revoke" {
			if !u.Admin() {
				s.forbidden(w, r)
				return
			}
			if r.PostForm.Get("action") == "service-revoke" {
				e = s.store.RevokeServiceKey(u.Username, r.PostForm.Get("id"))
			} else {
				days, _ := strconv.Atoi(r.PostForm.Get("days"))
				v.Secret, e = s.store.CreateServiceKey(u.Username, r.PostForm.Get("name"), r.PostForm.Get("network"), days)
			}
		} else if r.PostForm.Get("action") == "revoke" {
			e = s.store.RevokeAutomationKey(u.Username, r.PostForm.Get("id"))
		} else if r.PostForm.Get("action") == "" || r.PostForm.Get("action") == "create" {
			net := r.PostForm.Get("network")
			if !allowed(u, net) || ((r.PostForm.Get("scope") == "network" || strings.HasPrefix(r.PostForm.Get("scope"), "controller")) && !u.Admin()) {
				s.forbidden(w, r)
				return
			}
			days, _ := strconv.Atoi(r.PostForm.Get("days"))
			v.Secret, e = s.store.CreateAutomationKey(u.Username, r.PostForm.Get("name"), net, r.PostForm.Get("scope"), days, u.Version)
		} else {
			e = core.ErrInvalid
		}
		if e != nil {
			v.Error = "Could not update the access key. Check its name, network and expiry. Active key names must be unique for the selected network."
		}
	}
	for _, n := range s.store.Snapshot().Networks {
		if allowed(u, n.ID) {
			v.Networks = append(v.Networks, n)
		}
	}
	v.Keys = s.store.AutomationKeys(u.Username, u.Version)
	if u.Admin() {
		v.ServiceKeys = s.store.ServiceKeys()
		sort.Slice(v.ServiceKeys, func(i, j int) bool { return v.ServiceKeys[i].Name < v.ServiceKeys[j].Name })
	}
	sort.Slice(v.Keys, func(i, j int) bool { return v.Keys[i].Name < v.Keys[j].Name })
	renderHTML(w, "automation.html", v, 200)
}
func (s *Server) automationAuth(w http.ResponseWriter, r *http.Request) (core.AutomationKey, bool) {
	origin, _ := url.Parse(s.idp.Issuer)
	if !s.secure || r.TLS == nil || !strings.EqualFold(r.Host, origin.Host) || (r.Header.Get("Origin") != "" && r.Header.Get("Origin") != s.idp.Issuer) {
		fail(w, 403)
		return core.AutomationKey{}, false
	}
	k, ok := s.store.AutomationKey(bearer(r))
	if ok && k.Service {
		ok = k.Scope == "read" && s.networkExists(k.Network)
	} else if ok {
		u, exists := s.idp.Store.User(k.Owner)
		ok = exists && u.Version == k.IdentityVersion && allowed(u, k.Network) && s.networkExists(k.Network) && ((k.Scope != "network" && !k.ControllerScope()) || u.Admin())
	}
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="tunnelbun-automation"`)
		fail(w, 401)
	}
	if ok && !s.allowAutomationRequest(k.ID) {
		w.Header().Set("Retry-After", "60")
		fail(w, 429)
		return core.AutomationKey{}, false
	}
	return k, ok
}

type automationTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func autoTool(name, desc string, required ...string) automationTool {
	p := map[string]any{}
	for _, k := range required {
		p[k] = map[string]string{"type": "string"}
	}
	schema := map[string]any{"type": "object", "properties": p, "additionalProperties": false}
	if len(required) > 0 {
		schema["required"] = required
	}
	return automationTool{name, desc, schema}
}
func (s *Server) canInspectInventory(k core.AutomationKey) bool {
	u, _ := s.idp.Store.User(k.Owner)
	return k.Service || u.Admin()
}

func automationTools(k core.AutomationKey, inventory bool) []automationTool {
	if !k.ValidScope() {
		return nil
	}
	out := []automationTool{autoTool("network_status", "Inspect assigned network and gateway readiness."), autoTool("list_devices", "List owned devices on assigned network; administrators and administrator-issued service keys can inspect the network inventory."), autoTool("cluster_inventory", "Read reported Kubernetes inventory."), autoTool("dns_policy", "Read DNS filtering policy.")}
	if inventory {
		out = append(out, autoTool("access_policy", "Inspect network service permissions; changes require a signed-in administrator."))
	}
	if k.Scope == "devices" || k.Scope == "network" {
		out = append(out, autoTool("enroll_device", "Enroll static device using locally generated WireGuard public key; exact retries reuse active owned enrollment. Returns configuration without private key.", "name", "public_key"), autoTool("revoke_device", "Revoke your own static device; confirm exact ID.", "id", "confirm"))
	}
	if k.Scope == "network" {
		out = append(out, autoTool("set_dns_policy", "Replace DNS block and allow lists for this network. Confirm network ID; domain lists are whitespace-separated strings. Changes are audited.", "block", "allow", "confirm"))
	}
	if k.ControllerScope() {
		out = append(out, controllerTools(k.Scope == "controller")...)
	}
	return out
}
func (s *Server) runAutomation(k core.AutomationKey, name string, args map[string]string) (any, error) {
	known := "unknown"
	switch name {
	case "network_status", "list_devices", "cluster_inventory", "dns_policy", "access_policy", "enroll_device", "revoke_device", "set_dns_policy":
		known = name
	}
	for _, tool := range controllerTools(true) {
		if tool.Name == name {
			known = name
			break
		}
	}
	allowed := false
	var schema map[string]any
	for _, tool := range automationTools(k, s.canInspectInventory(k)) {
		if tool.Name == name {
			allowed = true
			schema = tool.InputSchema
			break
		}
	}
	if !allowed {
		if err := s.store.AuditAutomation(k, known, "denied"); err != nil {
			return nil, err
		}
		if known == "unknown" {
			return nil, core.ErrInvalid
		}
		return nil, core.ErrDenied
	}
	if err := s.store.AuditAutomation(k, known, "attempt"); err != nil {
		return nil, err
	}
	var result any
	var err error
	if !validAutomationArguments(schema, args) {
		err = core.ErrInvalid
	} else if knownControllerTool(name) {
		result, err = s.executeControllerAutomation(k, name, args)
	} else {
		result, err = s.executeAutomation(k, name, args)
	}
	outcome := "success"
	if errors.Is(err, core.ErrDenied) {
		outcome = "denied"
	} else if err != nil {
		outcome = "error"
	}
	if auditErr := s.store.AuditAutomation(k, known, outcome); auditErr != nil {
		// A mutation may already have committed with its own atomic audit.
		// Never claim success if the additional outcome could not be recorded.
		return nil, auditErr
	}
	return result, err
}

func (s *Server) executeAutomation(k core.AutomationKey, name string, args map[string]string) (any, error) {
	snap := s.store.Snapshot()
	inventory := s.canInspectInventory(k)
	if name != "enroll_device" && name != "revoke_device" && name != "set_dns_policy" && len(args) != 0 {
		return nil, core.ErrInvalid
	}
	switch name {
	case "network_status":
		for _, n := range snap.Networks {
			if n.ID == k.Network {
				r := s.readiness(snap, n)
				return map[string]any{"network": n, "ready": r.Ready, "status": r.Title, "detail": r.Detail, "gateway": snap.Gateways[n.ID], "version": buildinfo.String()}, nil
			}
		}
	case "list_devices":
		out := []map[string]any{}
		for _, n := range snap.Nodes {
			if n.Network == k.Network && !n.Revoked && (inventory || n.Owner == k.Owner) {
				out = append(out, map[string]any{"id": n.ID, "name": n.Name, "ip": n.IP, "static": n.Static, "ip6": n.IP6, "owned": n.Owner == k.Owner, "last_seen": n.LastSeen})
			}
		}
		return out, nil
	case "cluster_inventory":
		out := []map[string]any{}
		for _, n := range snap.Nodes {
			if n.Network == k.Network && !n.Revoked && !n.Static && (inventory || n.Owner == k.Owner) {
				h := s.store.Infrastructure(n.ID)
				out = append(out, map[string]any{"host": n.Name, "fresh": !h.Observed.IsZero(), "clusters": h.Clusters})
			}
		}
		return out, nil
	case "access_policy":
		if !inventory {
			return nil, core.ErrDenied
		}
		return snap.AccessPolicies[k.Network], nil
	case "dns_policy":
		return snap.DNSPolicies[k.Network], nil
	case "set_dns_policy":
		if k.Scope != "network" {
			return nil, core.ErrDenied
		}
		_, blockOK := args["block"]
		_, allowOK := args["allow"]
		if len(args) != 3 || !blockOK || !allowOK || args["confirm"] != k.Network {
			return nil, core.ErrInvalid
		}
		block, e := dnsfilter.ParseDomains(args["block"])
		if e != nil {
			return nil, core.ErrInvalid
		}
		allow, e := dnsfilter.ParseDomains(args["allow"])
		if e != nil {
			return nil, core.ErrInvalid
		}
		e = s.store.SetDNSPolicy(k.Network, k.Owner+" / key "+k.ID, core.DNSPolicy{Block: block, Allow: allow})
		return map[string]bool{"saved": e == nil}, e
	case "enroll_device":
		if k.Scope != "devices" && k.Scope != "network" {
			return nil, core.ErrDenied
		}
		if len(args) != 2 || !core.ValidName(args["name"]) || !core.ValidKey(args["public_key"]) {
			return nil, core.ErrInvalid
		}
		for _, n := range snap.Networks {
			if n.ID == k.Network && !s.readiness(snap, n).Ready {
				return nil, core.ErrConflict
			}
		}
		request := core.JoinRequest{Name: args["name"], PublicKey: args["public_key"]}
		retry := func() (any, bool, error) {
			id, cfg, found, e := s.store.ExistingStaticEnrollment(k.Network, k.Owner, request)
			if e != nil {
				return nil, true, e
			}
			if !found {
				return nil, false, nil
			}
			if !cfg.ViaGateway || len(cfg.Peers) != 1 {
				return nil, true, core.ErrConflict
			}
			return map[string]any{"id": id, "config": cfg}, true, nil
		}
		if result, found, e := retry(); found {
			return result, e
		}
		node, e := s.store.EnrollAuthorized(k.Network, k.Owner, request, true, k.Owner+" / key "+k.ID)
		if e != nil {
			if result, found, retryErr := retry(); found {
				return result, retryErr
			}
			return nil, e
		}
		cfg, e := s.store.Config(node.ID, node.Token)
		if e != nil || !cfg.ViaGateway || len(cfg.Peers) != 1 {
			_ = s.store.Revoke(node.ID, k.Owner)
			return nil, core.ErrConflict
		}
		return map[string]any{"id": node.ID, "config": cfg}, nil
	case "revoke_device":
		if k.Scope != "devices" && k.Scope != "network" {
			return nil, core.ErrDenied
		}
		if len(args) != 2 || args["id"] == "" || args["id"] != args["confirm"] {
			return nil, core.ErrInvalid
		}
		e := s.store.RevokeAutomationDevice(k, args["id"])
		return map[string]bool{"revoked": e == nil}, e
	}
	return nil, core.ErrInvalid
}
func (s *Server) automationAPI(w http.ResponseWriter, r *http.Request) {
	if !s.beginAutomation(w, true) {
		return
	}
	defer s.endAutomation(true)
	k, ok := s.automationAuth(w, r)
	if !ok {
		return
	}
	if !jsonRequest(r) {
		fail(w, 415)
		return
	}
	var a stringArguments
	if !decode(r, &a) || a == nil {
		fail(w, 400)
		return
	}
	out, e := s.runAutomation(k, r.PathValue("tool"), a)
	if e != nil {
		if errors.Is(e, core.ErrDenied) {
			fail(w, 403)
		} else {
			apiError(w, e)
		}
		return
	}
	writeJSON(w, out)
}
func (s *Server) mcp(w http.ResponseWriter, r *http.Request) {
	if !s.beginAutomation(w, true) {
		return
	}
	defer s.endAutomation(true)
	k, ok := s.automationAuth(w, r)
	if !ok {
		return
	}
	if !jsonRequest(r) {
		fail(w, 415)
		return
	}
	var q struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if !decode(r, &q) || q.JSONRPC != "2.0" || q.Method == "" {
		fail(w, 400)
		return
	}
	if v := r.Header.Get("MCP-Protocol-Version"); v != "" && !supportedMCP(v) && q.Method != "initialize" {
		fail(w, 400)
		return
	}
	if len(q.ID) > 0 {
		var id any
		if json.Unmarshal(q.ID, &id) != nil {
			fail(w, 400)
			return
		}
		switch id.(type) {
		case string, float64:
		default:
			fail(w, 400)
			return
		}
	}
	if len(q.ID) == 0 {
		if strings.HasPrefix(q.Method, "notifications/") {
			w.WriteHeader(202)
			return
		}
		fail(w, 400)
		return
	}
	respond := func(out any) { writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": out}) }
	rpcErr := func(code int, msg string) {
		writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": q.ID, "error": map[string]any{"code": code, "message": msg}})
	}
	switch q.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(q.Params) > 0 && json.Unmarshal(q.Params, &p) != nil {
			rpcErr(-32602, "Invalid initialize parameters")
			return
		}
		version := "2025-11-25"
		if supportedMCP(p.ProtocolVersion) {
			version = p.ProtocolVersion
		}
		respond(map[string]any{"protocolVersion": version, "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]string{"name": "tunnelbun", "version": buildinfo.Version}})
	case "ping":
		respond(map[string]any{})
	case "tools/list":
		respond(map[string]any{"tools": automationTools(k, s.canInspectInventory(k))})
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments stringArguments `json:"arguments"`
		}
		if json.Unmarshal(q.Params, &p) != nil || p.Name == "" {
			rpcErr(-32602, "Invalid arguments")
			return
		}
		out, e := s.runAutomation(k, p.Name, p.Arguments)
		var text string
		if e != nil {
			text = "Operation failed"
			if errors.Is(e, core.ErrDenied) {
				text = "Permission denied"
			} else if errors.Is(e, core.ErrInvalid) {
				text = "Invalid arguments or tool"
			} else if errors.Is(e, core.ErrConflict) || errors.Is(e, core.ErrFull) {
				text = "Conflict: refresh inventory before retrying"
			}
		} else {
			b, _ := json.Marshal(out)
			text = string(b)
		}
		respond(map[string]any{"content": []map[string]string{{"type": "text", "text": text}}, "isError": e != nil})
	default:
		rpcErr(-32601, "Method not found")
	}
}

// Bound concurrent API work and serialize permission changes against in-flight calls.
func (s *Server) beginAutomation(w http.ResponseWriter, exclusive ...bool) bool {
	select {
	case s.automationSlots <- struct{}{}:
	default:
		w.Header().Set("Retry-After", "1")
		fail(w, 429)
		return false
	}
	if len(exclusive) > 0 && exclusive[0] {
		s.accessMu.Lock()
	} else {
		s.accessMu.RLock()
	}
	return true
}
func (s *Server) endAutomation(exclusive ...bool) {
	if len(exclusive) > 0 && exclusive[0] {
		s.accessMu.Unlock()
	} else {
		s.accessMu.RUnlock()
	}
	<-s.automationSlots
}

func supportedMCP(v string) bool { return v == "2025-11-25" || v == "2025-06-18" || v == "2025-03-26" }

// Authenticated per-key fixed-window limit; expired windows are discarded.
func (s *Server) allowAutomationRequest(id string) bool { return s.allowRateRequest(id, 120) }

func (s *Server) allowRateRequest(id string, limit int) bool {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	now := time.Now()
	if s.automationRate == nil {
		s.automationRate = make(map[string]automationWindow)
	}
	for k, v := range s.automationRate {
		if !now.Before(v.until) {
			delete(s.automationRate, k)
		}
	}
	v := s.automationRate[id]
	if v.until.IsZero() {
		if len(s.automationRate) >= 1000 {
			return false
		}
		v.until = now.Add(time.Minute)
	}
	if v.count >= limit {
		return false
	}
	v.count++
	s.automationRate[id] = v
	return true
}
