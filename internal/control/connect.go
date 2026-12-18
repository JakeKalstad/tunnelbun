package control

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
	"tunnelbun/internal/agent"
	"tunnelbun/internal/core"
	"tunnelbun/internal/dnsfilter"
	"tunnelbun/internal/identity"
	"tunnelbun/pkg/tunnelbunclient"
)

type deviceRequest struct {
	Request       tunnelbunclient.Request
	Code, Owner   string
	Source        string
	Expires, Next time.Time
	Interval      time.Duration
	Denied        bool
}
type deviceFlow struct {
	mu       sync.Mutex
	requests map[string]*deviceRequest
}

func (d *deviceFlow) clean() {
	for k, v := range d.requests {
		if !time.Now().Before(v.Expires) {
			delete(d.requests, k)
		}
	}
}
func decode(r *http.Request, v any) bool {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF
}
func allowed(u identity.User, network string) bool {
	if !u.CanLogin() {
		return false
	}
	if u.Admin() {
		return true
	}
	for _, g := range u.Groups {
		if g == "tunnelbun-"+network {
			return true
		}
	}
	return false
}
func (s *Server) networkExists(id string) bool { return s.store.NetworkExists(id) }
func (s *Server) connectRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /api/v1/device/start", s.deviceStart)
	m.HandleFunc("POST /api/v1/device/poll", s.devicePoll)
	m.HandleFunc("GET /activate", s.activate)
	m.HandleFunc("POST /activate", s.activate)
	m.HandleFunc("GET /connect", s.connectPage)
	m.HandleFunc("POST /connect", s.export)
	m.HandleFunc("POST /gateway", s.gateway)
	m.HandleFunc("POST /dns", s.dnsPolicy)
}
func (s *Server) deviceStart(w http.ResponseWriter, r *http.Request) {
	var v tunnelbunclient.Request
	if !decode(r, &v) || !core.ValidName(v.Name) || !core.ValidKey(v.PublicKey) || !core.ValidEndpoint(v.Endpoint) || !s.networkExists(v.Network) {
		fail(w, 400)
		return
	}
	token, e := core.Secret()
	if e != nil {
		fail(w, 500)
		return
	}
	var raw [5]byte
	if _, e = rand.Read(raw[:]); e != nil {
		fail(w, 500)
		return
	}
	code := strings.ToUpper(hex.EncodeToString(raw[:]))
	code = code[:5] + "-" + code[5:]
	d := &s.devices
	d.mu.Lock()
	defer d.mu.Unlock()
	d.clean()
	source, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		source = r.RemoteAddr
	}
	pending := 0
	for _, q := range d.requests {
		if q.Source == source {
			pending++
		}
	}
	if pending >= 16 {
		w.Header().Set("Retry-After", "60")
		fail(w, 429)
		return
	}
	if !s.networkExists(v.Network) {
		fail(w, 400)
		return
	}
	if len(d.requests) >= 512 {
		fail(w, 429)
		return
	}
	for _, q := range d.requests {
		if q.Code == code {
			fail(w, 503)
			return
		}
	}
	d.requests[core.Hash(token)] = &deviceRequest{Request: v, Code: code, Source: source, Expires: time.Now().Add(10 * time.Minute), Next: time.Now().Add(5 * time.Second), Interval: 5 * time.Second}
	writeJSON(w, tunnelbunclient.Challenge{DeviceCode: token, UserCode: code, VerificationURI: s.idp.Issuer + "/activate", VerificationURIComplete: s.idp.Issuer + "/activate?code=" + url.QueryEscape(code), ExpiresIn: 600, Interval: 5})
}
func (s *Server) devicePoll(w http.ResponseWriter, r *http.Request) {
	s.accessMu.RLock()
	defer s.accessMu.RUnlock()
	var v struct {
		DeviceCode string `json:"device_code"`
	}
	if !decode(r, &v) || len(v.DeviceCode) != 43 {
		fail(w, 400)
		return
	}
	d := &s.devices
	d.mu.Lock()
	defer d.mu.Unlock()
	d.clean()
	key := core.Hash(v.DeviceCode)
	q := d.requests[key]
	if q == nil {
		fail(w, 404)
		return
	}
	if time.Now().Before(q.Next) {
		q.Interval += 5 * time.Second
		q.Next = time.Now().Add(q.Interval)
		fail(w, 429)
		return
	}
	q.Next = time.Now().Add(q.Interval)
	if q.Denied {
		delete(d.requests, key)
		fail(w, 403)
		return
	}
	if q.Owner == "" {
		w.WriteHeader(202)
		return
	}
	u, ok := s.idp.Store.User(q.Owner)
	if !ok || !allowed(u, q.Request.Network) {
		delete(d.requests, key)
		fail(w, 403)
		return
	}
	out, e := s.store.EnrollAuthorized(q.Request.Network, q.Owner, core.JoinRequest{Name: q.Request.Name, PublicKey: q.Request.PublicKey, Endpoint: q.Request.Endpoint}, false)
	if e != nil {
		delete(d.requests, key)
		apiError(w, e)
		return
	}
	delete(d.requests, key)
	writeJSON(w, out)
}

type devicePlatform struct{ ID, Label string }

type connectView struct {
	Platforms []devicePlatform
	Layout
	Code, Message, Name, Selected, Issuer string
	Networks, Allowed                     []core.Network
	Request                               *tunnelbunclient.Request
	QRAvailable                           bool
	DeviceType, AgentStep, AgentNamespace string
	AgentCommands                         map[string]string
	RuntimePath                           string
	PrivateCA, Bundles, Loopback          bool
	Fingerprint                           string
	Readiness                             []readiness
	OtherNetworks                         bool
}

func renderConnect(w http.ResponseWriter, name string, v connectView) { renderHTML(w, name, v, 200) }
func (s *Server) activate(w http.ResponseWriter, r *http.Request) {
	sess, u, ok := s.idp.Auth(r)
	if !ok {
		dest := "tunnelbun-activate"
		if code := r.URL.Query().Get("code"); identity.ValidDeviceCode(code) {
			dest += ":" + code
		}
		http.Redirect(w, r, "/login?request="+url.QueryEscape(dest), 303)
		return
	}
	v := connectView{Layout: s.layout(r, "Activate a device", "activate")}
	if r.Method == "GET" {
		if code := r.URL.Query().Get("code"); identity.ValidDeviceCode(code) {
			v.Code = code
		}
		renderConnect(w, "activate.html", v)
		return
	}
	if r.ParseForm() != nil || r.PostForm.Get("csrf") != sess.CSRF {
		fail(w, 403)
		return
	}
	code := strings.ToUpper(strings.TrimSpace(r.PostForm.Get("code")))
	d := &s.devices
	d.mu.Lock()
	defer d.mu.Unlock()
	d.clean()
	for _, q := range d.requests {
		if q.Code != code || q.Owner != "" || q.Denied {
			continue
		}
		if !allowed(u, q.Request.Network) {
			fail(w, 403)
			return
		}
		switch r.PostForm.Get("decision") {
		case "allow":
			q.Owner = u.Username
			v.Message = "Device approved. Return to your device."
		case "deny":
			q.Denied = true
			v.Message = "Device denied."
		default:
			v.Code = code
			copy := q.Request
			v.Request = &copy
		}
		renderConnect(w, "activate.html", v)
		return
	}
	v.Message = "Code not found or expired."
	renderConnect(w, "activate.html", v)
}

var agentNamespaceRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

func (s *Server) connectionView(r *http.Request, u identity.User) connectView {
	v := connectView{Layout: s.layout(r, "Connect a device", "connect"), Issuer: s.idp.Issuer, Selected: r.URL.Query().Get("network")}
	v.Platforms = []devicePlatform{{"android", "Android"}, {"ios", "iPhone / iPad"}, {"windows", "Windows"}, {"mac", "Mac"}, {"linux", "Linux"}, {"tv", "Google TV"}, {"cast", "Chromecast / IoT"}, {"computer", "Other"}, {"agent", "AI agent"}}
	v.AgentStep = r.URL.Query().Get("step")
	v.AgentNamespace = r.URL.Query().Get("namespace")
	if !agentNamespaceRE.MatchString(v.AgentNamespace) {
		v.AgentNamespace = "ai-agent"
	}
	v.RuntimePath = r.URL.Query().Get("runtime")
	if !regexp.MustCompile(`^/(opt|usr)/[a-zA-Z0-9_./+-]+$`).MatchString(v.RuntimePath) || strings.Contains(v.RuntimePath, "..") {
		v.RuntimePath = "/opt/hermes/venv/bin/hermes"
	}
	if v.AgentStep != "run" && v.AgentStep != "verify" && v.AgentStep != "runtime" {
		v.AgentStep = "profile"
	}
	v.PrivateCA = len(s.settings.PrivateCA) > 0
	v.Fingerprint = s.settings.CAFingerprint
	v.Bundles = s.bundleReady()
	origin, _ := url.Parse(s.idp.Issuer)
	v.Loopback = origin.Scheme != "https" || origin.Hostname() == "localhost" || origin.Hostname() == "127.0.0.1" || origin.Hostname() == "::1"
	v.AgentCommands = map[string]string{}
	ua := strings.ToLower(r.UserAgent())
	v.DeviceType = "computer"
	switch {
	case strings.Contains(ua, "android"):
		v.DeviceType = "android"
	case strings.Contains(ua, "iphone") || strings.Contains(ua, "ipad"):
		v.DeviceType = "ios"
	case strings.Contains(ua, "windows"):
		v.DeviceType = "windows"
	case strings.Contains(ua, "macintosh"):
		v.DeviceType = "mac"
	case strings.Contains(ua, "linux"):
		v.DeviceType = "linux"
	}
	// Allow the administrator to provision a different device from their browser.
	switch platform := r.URL.Query().Get("platform"); platform {
	case "android", "ios", "windows", "mac", "linux", "tv", "cast", "computer", "agent":
		v.DeviceType = platform
	}
	_, e := exec.LookPath("qrencode")
	v.QRAvailable = e == nil
	snap := s.store.Snapshot()
	// Suggest a memorable, unused name so the common path needs no typing.
	base := map[string]string{"android": "android-phone", "ios": "apple-mobile", "windows": "windows-pc", "mac": "mac", "linux": "linux-pc", "computer": "computer", "tv": "living-room-tv", "cast": "chromecast", "agent": "ai-agent"}[v.DeviceType]
	used := map[string]bool{}
	for _, n := range snap.Nodes {
		if n.Owner == u.Username && !n.Revoked {
			used[n.Name] = true
		}
	}
	v.Name = base
	for i := 2; used[v.Name]; i++ {
		v.Name = fmt.Sprintf("%s-%d", base, i)
	}
	for _, n := range snap.Networks {
		if allowed(u, n.ID) && v.Selected != "" && v.Selected != n.ID {
			v.OtherNetworks = true
		}
		if allowed(u, n.ID) && (v.Selected == "" || v.Selected == n.ID) {
			v.Allowed = append(v.Allowed, n)
			if !v.Loopback {
				v.AgentCommands[n.ID] = s.installCommand(n.ID, "", "")
			}
			ready := s.readiness(snap, n)
			v.Readiness = append(v.Readiness, ready)
			if ready.Ready {
				v.Networks = append(v.Networks, n)
			}
		}
	}
	return v
}
func (s *Server) connectPage(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.idp.Auth(r)
	if !ok {
		dest := "tunnelbun-connect"
		if r.URL.Query().Get("platform") == "agent" {
			dest = "tunnelbun-agent"
		}
		if net := r.URL.Query().Get("network"); core.ValidNetworkID(net) {
			dest += ":" + net
		}
		http.Redirect(w, r, "/login?request="+url.QueryEscape(dest), 303)
		return
	}
	v := s.connectionView(r, u)
	renderConnect(w, connectTemplate(v), v)
}
func connectTemplate(v connectView) string {
	if v.DeviceType == "agent" {
		return "agent-connect.html"
	}
	return "connect.html"
}
func (s *Server) export(w http.ResponseWriter, r *http.Request) {
	s.accessMu.RLock()
	defer s.accessMu.RUnlock()
	sess, u, ok := s.idp.Auth(r)
	if !ok || r.ParseForm() != nil || r.PostForm.Get("csrf") != sess.CSRF {
		fail(w, 403)
		return
	}
	net, name := r.PostForm.Get("network"), r.PostForm.Get("name")
	q := r.URL.Query()
	q.Set("network", net)
	q.Set("platform", r.PostForm.Get("platform"))
	r.URL.RawQuery = q.Encode()
	if !allowed(u, net) || !core.ValidName(name) {
		v := s.connectionView(r, u)
		v.Name = name
		v.Selected = net
		v.Error = "Select an authorised network and a valid device name (letters, digits, dot, underscore or hyphen)."
		status := 400
		if !allowed(u, net) {
			status = 403
		}
		renderHTML(w, connectTemplate(v), v, status)
		return
	}
	snap := s.store.Snapshot()
	ready := false
	for _, n := range snap.Networks {
		if n.ID == net {
			ready = s.readiness(snap, n).Ready
			break
		}
	}
	if !ready {
		v := s.connectionView(r, u)
		v.Name = name
		v.Error = "This network is not ready for a WireGuard export. Complete the gateway readiness checks below, then refresh."
		renderHTML(w, connectTemplate(v), v, 409)
		return
	}
	qr := r.PostForm.Get("format") == "qr"
	if qr {
		if _, e := exec.LookPath("qrencode"); e != nil {
			v := s.connectionView(r, u)
			v.Name = name
			v.Error = "QR generation is unavailable. Download the configuration instead, or ask your administrator to install qrencode."
			renderHTML(w, connectTemplate(v), v, 503)
			return
		}
	}
	k, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		fail(w, 500)
		return
	}
	raw := k.Bytes()
	raw[0] &= 248
	raw[31] &= 127
	raw[31] |= 64
	priv := base64.StdEncoding.EncodeToString(raw)
	pub := base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	node, e := s.store.EnrollAuthorized(net, u.Username, core.JoinRequest{Name: name, PublicKey: pub}, true)
	if errors.Is(e, core.ErrConflict) {
		v := s.connectionView(r, u)
		v.Name = name
		v.Selected = net
		v.Error = "A device with that name is already enrolled. Choose a new name or revoke the old device in My devices."
		renderHTML(w, connectTemplate(v), v, 409)
		return
	}
	if e != nil {
		apiError(w, e)
		return
	}
	success := false
	defer func() {
		if !success {
			_ = s.store.Revoke(node.ID, u.Username)
		}
	}()
	cfg, e := s.store.Config(node.ID, node.Token)
	if e != nil || !cfg.ViaGateway || len(cfg.Peers) != 1 {
		fail(w, 409)
		return
	}
	p := cfg.Peers[0]
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s/32", priv, cfg.IP)
	if cfg.IP6 != "" {
		fmt.Fprintf(&b, ", %s/128", cfg.IP6)
	}
	b.WriteString("\n")
	if cfg.DNS != "" {
		fmt.Fprintf(&b, "DNS = %s", cfg.DNS)
		if cfg.DNS6 != "" {
			fmt.Fprintf(&b, ", %s", cfg.DNS6)
		}
		b.WriteString("\n")
	}
	routes := cfg.Prefix
	if cfg.Prefix6 != "" {
		routes += ", " + cfg.Prefix6
	}
	if cfg.Subnet6 != "" {
		routes += ", " + cfg.Subnet6
	}
	if cfg.Subnet != "" {
		routes += ", " + cfg.Subnet
	}
	fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n", p.PublicKey, p.Endpoint, routes)
	if qr {
		qrctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(qrctx, "qrencode", "-t", "PNG", "-o", "-", "-s", "5")
		cmd.Stdin = strings.NewReader(b.String())
		var buf bytes.Buffer
		cmd.Stdout = &buf
		if e = cmd.Run(); e != nil {
			v := s.connectionView(r, u)
			v.Name = name
			v.Error = "QR generation failed; try downloading the configuration instead."
			renderHTML(w, connectTemplate(v), v, 503)
			return
		}
		// Only this response may display a data image; the payload never leaves the page.
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		v := struct {
			Layout
			Name string
			QR   template.URL
		}{s.layout(r, "Scan your configuration", "connect"), name, template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()))}
		success = renderHTML(w, "qr.html", v, 200)
		return
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
		filename := wireguardFilename(name, node.ID) + ".conf"
		if r.PostForm.Get("platform") == "agent" {
			filename = "tunnelbun-agent-" + wireguardFilename(name, node.ID) + ".conf"
		}
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
		_, e = io.WriteString(w, b.String())
	}
	success = e == nil
}
func (s *Server) gateway(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.post(w, r)
	if !ok {
		return
	}
	// If a fresh agent has reported its real interfaces, reject impossible routing before saving.
	h := s.store.Health(r.PostForm.Get("node"))
	v4 := strings.TrimSpace(r.PostForm.Get("subnet"))
	v6 := strings.TrimSpace(r.PostForm.Get("subnet6"))
	if len(h.LAN) > 0 && (v4 != "" || v6 != "") && (v4 == "" || core.ValidSubnet(v4)) && (v6 == "" || core.ValidSubnet6(v6)) {
		if _, err := agent.ResolveLAN(h.LAN, v4, v6); err != nil {
			r.SetPathValue("id", r.PostForm.Get("network"))
			s.renderGatewaySetup(w, r, "Advertised LAN does not match one reported interface: "+err.Error()+". Select the detected LAN or clear the incorrect prefix.", 400, true)
			return
		}
	}
	if e := s.store.SetGatewayDual(r.PostForm.Get("network"), r.PostForm.Get("node"), strings.TrimSpace(r.PostForm.Get("subnet")), strings.TrimSpace(r.PostForm.Get("subnet6")), sess.Username, r.PostForm.Get("dns") == "1", r.PostForm.Get("discovery") == "1"); e != nil {
		msg := "Gateway settings could not be written. Check the controller service logs and state storage permissions."
		status := http.StatusInternalServerError
		if errors.Is(e, core.ErrInvalid) || errors.Is(e, core.ErrConflict) {
			msg = e.Error()
			status = http.StatusBadRequest
		} else {
			log.Printf("save gateway: %v", e)
		}
		id := r.PostForm.Get("network")
		if core.ValidNetworkID(id) {
			r.SetPathValue("id", id)
			s.renderGatewaySetup(w, r, msg, status, true)
		} else {
			s.networkResult(w, r, id, msg, status)
		}
		return
	}
	dest := networkURL(r.PostForm.Get("network"))
	if r.PostForm.Get("return") == "setup" {
		dest += "/setup"
	}
	http.Redirect(w, r, dest+"?saved=gateway", 303)
}

func (s *Server) dnsPolicy(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.post(w, r)
	if !ok {
		return
	}
	block, e := dnsfilter.ParseDomains(r.PostForm.Get("block"))
	if e != nil {
		s.networkResult(w, r, r.PostForm.Get("network"), "Invalid DNS domain list. Use one valid domain per line.", 400)
		return
	}
	allow, e := dnsfilter.ParseDomains(r.PostForm.Get("allow"))
	if e != nil {
		s.networkResult(w, r, r.PostForm.Get("network"), "Invalid DNS domain list. Use one valid domain per line.", 400)
		return
	}
	if e = s.store.SetDNSPolicy(r.PostForm.Get("network"), sess.Username, core.DNSPolicy{Block: block, Allow: allow}); e != nil {
		s.networkResult(w, r, r.PostForm.Get("network"), "Could not save DNS policy.", 400)
		return
	}
	http.Redirect(w, r, networkURL(r.PostForm.Get("network"))+"?saved=dns", 303)
}

// Android and wg-quick restrict tunnel names to 15 characters. A short ID suffix avoids download collisions.
func wireguardFilename(name, id string) string {
	if len(name) > 8 {
		name = name[:8]
	}
	return name + "-" + core.Hash(id)[:6]
}
