package control

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"tunnelbun/internal/buildinfo"
	"tunnelbun/internal/core"
	"tunnelbun/internal/identity"
	"tunnelbun/internal/mobilepush"
	"tunnelbun/internal/persistence"
	"tunnelbun/internal/rtcice"
)

//go:embed web/*
var assets embed.FS
var templates = template.Must(template.New("web").Funcs(template.FuncMap{"member": func(groups []string, name string) bool {
	for _, g := range groups {
		if g == name {
			return true
		}
	}
	return false
}}).ParseFS(assets, "web/*.html"))

func init() {
	template.Must(templates.Parse(identity.SecurityContent))
}

type Settings struct {
	Inbox             core.InboxRepository
	Push              core.PushRepository
	PushSender        *mobilepush.Sender
	ZeroDataRetention bool
	BaseURL           string
	AgentDownloadDir  string
	PrivateCA         []byte
	CAFingerprint     string
	TURN              *rtcice.Config
	IdentityStore     *identity.Store
	AuditHistory      func(int64, int) ([]persistence.AuditRecord, error)
	CommitDomains     func(core.Data, core.Data, identity.State, identity.State) error
}
type Server struct {
	store           *core.Store
	rtc             rtcStore
	apps            appManager
	rtcPresence     map[string]rtcPresence
	pushQueue       chan string
	idp             *identity.Provider
	secure          bool
	devices         deviceFlow
	onboardMu       sync.Mutex
	accessMu        sync.RWMutex
	automationSlots chan struct{}
	rateMu          sync.Mutex
	automationRate  map[string]automationWindow
	signupSlots     chan struct{}
	settings        Settings
}
type page struct {
	ComputeByDevice map[string][]appConnector
	Wizard          overviewWizard
	Capabilities    capabilitiesView
	ShowCreate      bool
	LegacySetup     bool
	Layout
	Issuer, Invite, Query, FilterNetwork, FilterState string
	Data                                              core.Data
	Network, Draft                                    core.Network
	Counts                                            map[string]int
	PeerDetails                                       map[string]peerDisplay
	Active, Recent, Matches                           int
	Rows                                              []core.Node
	Events                                            []core.Audit
	Pagination                                        Pager
}

func New(ctx context.Context, st *core.Store, c Settings) (http.Handler, error) {
	if c.CommitDomains == nil {
		return nil, errors.New("cross-domain transaction coordinator required")
	}
	return newServer(ctx, st, c)
}

// newServer also supports explicit non-atomic file fixtures in tests.
func newServer(ctx context.Context, st *core.Store, c Settings) (http.Handler, error) {
	_ = ctx
	if c.TURN != nil {
		if e := c.TURN.Validate(); e != nil {
			return nil, e
		}
		if !strings.HasPrefix(c.BaseURL, "https://") {
			return nil, errors.New("TURN credentials require HTTPS")
		}
	}
	ids := c.IdentityStore
	if ids == nil {
		return nil, errors.New("identity store required")
	}
	p, e := identity.New(ids, c.BaseURL)
	if e != nil {
		return nil, e
	}
	s := &Server{store: st, idp: p, settings: c, secure: strings.HasPrefix(p.Issuer, "https://"), devices: deviceFlow{requests: make(map[string]*deviceRequest)}, signupSlots: make(chan struct{}, 2), automationSlots: make(chan struct{}, 16)}
	if s.pushEnabled() {
		s.pushQueue = make(chan string, 128)
		go s.pushLoop(ctx)
	}
	return s.routes(), nil
}
func (s *Server) routes() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", s.dashboard)
	m.HandleFunc("GET /start", s.startPage)
	m.HandleFunc("POST /start", s.startCreate)
	m.HandleFunc("GET /networks", s.adminPage)
	m.HandleFunc("GET /networks/{id}", s.adminPage)
	m.HandleFunc("GET /networks/{id}/setup", s.setupGateway)
	m.HandleFunc("POST /networks/{id}/endpoint", s.updateEndpoint)
	m.HandleFunc("GET /networks/{id}/discovery", s.discoveryPage)
	m.HandleFunc("GET /api/v1/nodes/{id}/discovery", s.discoveryAPI)
	m.HandleFunc("POST /api/v1/nodes/{id}/discovery", s.discoveryAPI)
	m.HandleFunc("GET /downloads/{file}", s.downloadAgent)
	m.HandleFunc("GET /dns", s.dnsPage)
	m.HandleFunc("POST /api/v1/nodes/{id}/dns-report", s.dnsReportAPI)
	m.HandleFunc("GET /devices", s.adminPage)
	m.HandleFunc("GET /my-devices", s.myDevices)
	m.HandleFunc("GET /audit", s.adminPage)
	m.HandleFunc("GET /docs", s.docs)
	m.HandleFunc("GET /docs/{topic}", s.docs)
	m.HandleFunc("GET /docs/images/{file}", s.docImage)
	s.idp.RenderAccountSecurity = func(w http.ResponseWriter, v identity.SecurityView, status int) {
		renderHTML(w, "security.html", v, status)
	}
	s.idp.Register(m)
	s.identityRoutes(m)
	s.connectRoutes(m)
	s.onboardingRoutes(m)
	s.rtcRoutes(m)
	s.pushRoutes(m)
	s.clusterRoutes(m)
	s.applicationRoutes(m)
	s.automationRoutes(m)
	s.operationRoutes(m)
	s.accessRoutes(m)
	m.HandleFunc("GET /remote-access", s.remoteAccess)
	m.HandleFunc("POST /remote-access", s.remoteAccess)
	m.HandleFunc("GET /operations", s.opsPage)
	m.HandleFunc("GET /privacy", s.privacyPage)
	m.HandleFunc("GET /quickstart-ai", s.aiQuickstart)
	m.HandleFunc("POST /quickstart-ai/confirm", s.aiConfirm)
	m.HandleFunc("GET /agents", s.executionPage)
	m.HandleFunc("POST /agents", s.executionAction)
	m.HandleFunc("POST /api/v1/execution-hosts/{id}/poll", s.executionPoll)
	m.HandleFunc("GET /relay", s.relayPage)
	m.HandleFunc("GET /capabilities", s.capabilitiesPage)
	m.HandleFunc("POST /api/v1/nodes/{id}/infrastructure", s.infrastructureAPI)
	m.HandleFunc("POST /logout", s.logout)
	m.HandleFunc("POST /invites", s.invite)
	m.HandleFunc("POST /networks/{action}", s.networkAction)
	m.HandleFunc("POST /nodes/{id}/revoke", s.revoke)
	m.HandleFunc("POST /api/v1/join", s.join)
	m.HandleFunc("GET /api/v1/nodes/{id}/config", s.config)
	m.HandleFunc("POST /api/v1/nodes/{id}/health", s.healthAPI)
	m.HandleFunc("GET /copy-command.js", func(w http.ResponseWriter, r *http.Request) {
		b, _ := assets.ReadFile("web/copy-command.js")
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Write(b)
	})
	m.HandleFunc("GET /style.css", func(w http.ResponseWriter, r *http.Request) {
		b, _ := assets.ReadFile("web/style.css")
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "public, no-cache")
		w.Header().Set("ETag", `"`+core.Hash(string(b))+`"`)
		http.ServeContent(w, r, "style.css", time.Time{}, bytes.NewReader(b))
	})
	m.HandleFunc("GET /brand/{file}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("file")
		switch name {
		case "bun-icon.svg", "bun-hello.svg", "bun-agent.svg", "favicon.svg", "bun-192.png", "bun-512.png":
		default:
			http.NotFound(w, r)
			return
		}
		b, err := assets.ReadFile("web/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if strings.HasSuffix(name, ".png") {
			w.Header().Set("Content-Type", "image/png")
		} else {
			w.Header().Set("Content-Type", "image/svg+xml")
		}
		w.Header().Set("Cache-Control", "public, no-cache")
		w.Header().Set("ETag", `"`+core.Hash(string(b))+`"`)
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(b))
	})
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		if s.secure {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		limit := int64(16384)
		if r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/rtc/") && strings.HasSuffix(r.URL.Path, "/signal") {
			limit = 256 << 10
		}
		if r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/api/v1/nodes/") && (strings.HasSuffix(r.URL.Path, "/discovery") || strings.HasSuffix(r.URL.Path, "/dns-report")) {
			limit = 512 << 10
		}
		if r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/api/v1/nodes/") && (strings.HasSuffix(r.URL.Path, "/health") || strings.HasSuffix(r.URL.Path, "/infrastructure")) {
			limit = 64 << 10
		}
		if r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/api/v1/execution-hosts/") && strings.HasSuffix(r.URL.Path, "/poll") {
			limit = 64 << 10
		}
		if r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/api/v1/cluster-connectors/") {
			limit = 64 << 10
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		m.ServeHTTP(w, r)
	})
}
func (s *Server) auth(r *http.Request) (identity.Session, bool) {
	v, u, ok := s.idp.Auth(r)
	return v, ok && u.Admin()
}
func (s *Server) post(w http.ResponseWriter, r *http.Request) (identity.Session, bool) {
	v, ok := s.requireAdmin(w, r)
	if !ok || !s.validBrowserForm(w, r, v) {
		return identity.Session{}, false
	}
	return v, true
}
func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	l := s.layout(r, "Overview", "overview")
	if l.User != "" && !l.Admin {
		http.Redirect(w, r, "/my-devices", 303)
		return
	}
	v := s.makePage(r, "overview")
	v.Title = "Overview"
	if v.Admin {
		v.LegacySetup = r.URL.Query().Has("step")
		v.Wizard = s.overviewSetup(r, v.Data)
		v.Capabilities = s.capabilities(r, v.Data)
	}
	renderHTML(w, "index.html", v, 200)
}
func (s *Server) invite(w http.ResponseWriter, r *http.Request) {
	v, ok := s.post(w, r)
	if !ok {
		return
	}
	id := r.PostForm.Get("network")
	x, e := s.store.NewInvite(id, v.Username)
	if e != nil {
		s.networkResult(w, r, id, "Could not create an enrolment token.", 400)
		return
	}
	p := s.makePage(r, "network")
	for _, n := range p.Data.Networks {
		if n.ID == id {
			p.Network = n
		}
	}
	p.Title = p.Network.Label()
	p.Invite = x
	renderHTML(w, "index.html", p, 200)
}
func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	s.accessMu.Lock()
	defer s.accessMu.Unlock()
	v, u, ok := s.userPost(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	n, exists := s.store.Snapshot().Nodes[id]
	if !exists || (!u.Admin() && n.Owner != u.Username) {
		fail(w, 404)
		return
	}
	if e := s.store.Revoke(id, v.Username); e != nil {
		fail(w, 500)
		return
	}
	dest := "/my-devices"
	if u.Admin() && r.PostForm.Get("return") != "my-devices" {
		dest = "/devices"
	}
	http.Redirect(w, r, dest+"?saved=revoke", 303)
}
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.userPost(w, r); !ok {
		return
	}
	s.idp.Logout(w, r)
	http.Redirect(w, r, "/", 303)
}
func bearer(r *http.Request) string {
	v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(v) != 43 {
		return ""
	}
	return v
}
func fail(w http.ResponseWriter, status int) { http.Error(w, http.StatusText(status), status) }
func apiError(w http.ResponseWriter, e error) {
	switch {
	case errors.Is(e, core.ErrDenied):
		fail(w, 401)
	case errors.Is(e, core.ErrInvalid):
		fail(w, 400)
	case errors.Is(e, core.ErrFull), errors.Is(e, core.ErrConflict):
		fail(w, 409)
	default:
		log.Print("store operation failed")
		fail(w, 500)
	}
}
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if e := json.NewEncoder(w).Encode(v); e != nil {
		log.Print("response write failed")
	}
}
func (s *Server) join(w http.ResponseWriter, r *http.Request) {
	s.accessMu.RLock()
	defer s.accessMu.RUnlock()
	x := bearer(r)
	if x == "" {
		fail(w, 401)
		return
	}
	var j core.JoinRequest
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&j) != nil || d.Decode(new(any)) != io.EOF {
		fail(w, 400)
		return
	}
	if e := s.reconcileAccess(); e != nil {
		apiError(w, e)
		return
	}
	out, e := s.store.Join(x, j)
	if e != nil {
		apiError(w, e)
		return
	}
	writeJSON(w, out)
}
func (s *Server) config(w http.ResponseWriter, r *http.Request) {
	x := bearer(r)
	if x == "" {
		fail(w, 401)
		return
	}
	if e := s.reconcileAccess(); e != nil {
		apiError(w, e)
		return
	}
	v, e := s.store.Config(r.PathValue("id"), x)
	if e != nil {
		apiError(w, e)
		return
	}
	if v.AccessRestricted && r.Header.Get("X-Tunnelbun-Access-Policy") != "1" {
		fail(w, 403)
		return
	}
	v.ZeroDataRetention = s.settings.ZeroDataRetention
	v.ControllerVersion = buildinfo.String()
	if v.Gateway && v.GatewayDNS {
		v.ApplicationDNS = s.applicationDNS(v.Network)
	}
	writeJSON(w, v)
}

func (s *Server) reconcileAccess() error {
	return s.store.ReconcileAccessVersioned(s.idp.Store.AccessRevision, func(owner, network string) bool { u, ok := s.idp.Store.User(owner); return ok && allowed(u, network) })
}
