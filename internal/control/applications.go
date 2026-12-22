package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"tunnelbun/internal/core"
	"unicode"
)

const appFresh = 45 * time.Second
const appJobTTL = 2 * time.Minute

var appName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}[a-z0-9]$|^[a-z]$`)
var appImage = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]{0,230}(:[A-Za-z0-9._-]+|@sha256:[a-f0-9]{64})$`)
var appUID = regexp.MustCompile(`^[a-zA-Z0-9-]{1,80}$`)
var appEnv = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
var appLabel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)

type appPreset struct {
	Key, Label, Description, Image, SecretKeys string
	Port, CPU, Memory, Storage                 int
}

var appPresets = []appPreset{
	{"postgres", "PostgreSQL", "Relational database", "postgres:17", "POSTGRES_PASSWORD (optional POSTGRES_USER, POSTGRES_DB)", 5432, 1000, 1024, 10},
	{"redis", "Redis", "Cache and key-value storage", "redis:7-alpine", "REDIS_PASSWORD", 6379, 500, 512, 2},
	{"rabbitmq", "RabbitMQ", "Message broker", "rabbitmq:4", "RABBITMQ_DEFAULT_USER, RABBITMQ_DEFAULT_PASS", 5672, 1000, 1024, 5},
	{"mariadb", "MariaDB", "Relational database", "mariadb:11.4", "MARIADB_ROOT_PASSWORD (optional MARIADB_DATABASE, MARIADB_USER, MARIADB_PASSWORD)", 3306, 1000, 1024, 10},
	{"memcached", "Memcached", "In-memory cache (no authentication by default)", "memcached:1.6-alpine", "", 11211, 250, 128, 0},
	{"nginx", "NGINX", "Non-root web server for internal HTTP", "nginxinc/nginx-unprivileged:1.28-alpine", "", 8080, 250, 128, 0},
	{"nats", "NATS", "Internal messaging (configure authentication in a custom image if needed)", "nats:2-alpine", "", 4222, 500, 256, 0},
	{"custom", "Custom container", "Your own HTTP API, worker, or other service", "", "", 8080, 500, 512, 0},
}

func presetByKey(key string) (appPreset, bool) {
	for _, p := range appPresets {
		if p.Key == key {
			return p, true
		}
	}
	return appPreset{}, false
}

type appSpec struct {
	Name           string            `json:"name"`
	Preset         string            `json:"preset"`
	Image          string            `json:"image"`
	Port           int               `json:"port"`
	Replicas       int               `json:"replicas"`
	CPU            int               `json:"cpu_milli"`
	Memory         int               `json:"memory_mib"`
	Storage        int               `json:"storage_gib"`
	GPU            int               `json:"gpu"`
	UID            int               `json:"uid"`
	Secret         string            `json:"secret"`
	CredentialMode string            `json:"credential_mode,omitempty"`
	Env            map[string]string `json:"env"`
	Command        []string          `json:"command"`
	Args           []string          `json:"args"`
}
type appReport struct {
	Name     string       `json:"name"`
	Preset   string       `json:"preset"`
	Image    string       `json:"image"`
	UID      string       `json:"uid"`
	Port     int          `json:"port"`
	Replicas int          `json:"replicas"`
	Ready    int          `json:"ready"`
	Storage  int          `json:"storage_gib"`
	Service  bool         `json:"service"`
	Secret   string       `json:"secret,omitempty"`
	Mesh     *meshDisplay `json:"-"`
}
type appJob struct {
	ID       string   `json:"id"`
	Action   string   `json:"action"`
	Name     string   `json:"name"`
	UID      string   `json:"uid"`
	Spec     *appSpec `json:"spec,omitempty"`
	Replicas int      `json:"replicas"`
	Image    string   `json:"image"`
}
type appResult struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Code   string `json:"code,omitempty"`
}
type appPoll struct {
	Cluster      string        `json:"cluster"`
	Namespace    string        `json:"namespace"`
	Apps         []appReport   `json:"apps"`
	Healthy      bool          `json:"healthy"`
	Result       *appResult    `json:"result,omitempty"`
	MeshNode     string        `json:"mesh_node,omitempty"`
	MeshIP       string        `json:"mesh_ip,omitempty"`
	MeshReady    []string      `json:"mesh_ready,omitempty"`
	Diagnostic   appDiagnostic `json:"diagnostic,omitempty"`
	GPUInventory gpuInventory  `json:"gpu_inventory,omitempty"`
	AIStatus     []aiStatus    `json:"ai_status,omitempty"`
	AIResult     *appResult    `json:"ai_result,omitempty"`
}
type appConnector struct {
	ID, Name, Cluster, Namespace string
	HostName                     string
	Seen                         time.Time
	Fresh, Healthy, Revoked      bool
	PairPending                  bool
	Apps                         []appReport
	Job                          *appJob
	JobTime                      time.Time
	Delivered                    bool
	LastResult                   string
	Diagnostic                   appDiagnostic
	Setup                        clusterSetupProgress
	GPUInventory                 gpuInventory
	LastHealthy                  time.Time
	AIWatches                    map[string]aiWatch
	AIJob                        *aiControlJob
	AIJobTime                    time.Time
	AIDelivered                  bool
	AILastResult                 string
	MeshNode, MeshIP             string
	MeshReady                    map[string]bool
	Publications                 map[string]meshPublication
}
type appManager struct {
	mu         sync.Mutex
	connectors map[string]appConnector
	pairings   map[string]clusterPairChallenge
}
type appView struct {
	Inventory computeInventory
	Layout
	Connectors                                       []appConnector
	Selected                                         appConnector
	Presets                                          []appPreset
	Preset                                           appPreset
	HostID, Token, Issuer                            string
	GPUConnect, NewConnection                        bool
	ZDR, AIConnect, AIEligible                       bool
	MeshDevices, MeshPeers                           []meshDevice
	Search, Repo, RegistryError, Image, RegisterName string
	ImageRepos                                       []imageRepo
	ImageTags                                        []imageTag
	Draft                                            url.Values
	AIDraft                                          string
}

func appClean(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func validAppImage(s string) bool {
	return len(s) <= 255 && appImage.MatchString(s) && !strings.Contains(s, "//")
}
func validAppReport(a appReport) bool {
	_, ok := presetByKey(a.Preset)
	return ok && (a.Secret == "" || appSecretName.MatchString(a.Secret)) && appName.MatchString(a.Name) && validAppImage(a.Image) && appUID.MatchString(a.UID) && a.Port >= 1 && a.Port <= 65535 && a.Replicas >= 0 && a.Replicas <= 8 && a.Ready >= 0 && a.Ready <= a.Replicas && a.Storage >= 0 && a.Storage <= 500
}
func appInt(form url.Values, key string, min, max int) (int, error) {
	n, e := strconv.Atoi(form.Get(key))
	if e != nil || n < min || n > max {
		return 0, fmt.Errorf("%s must be between %d and %d", key, min, max)
	}
	return n, nil
}
func appArray(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var values []string
	if len(raw) > 2048 || json.Unmarshal([]byte(raw), &values) != nil || len(values) > 24 {
		return nil, fmt.Errorf("command and arguments must be JSON arrays of strings")
	}
	for _, v := range values {
		if !appClean(v, 512) {
			return nil, fmt.Errorf("invalid command or argument")
		}
	}
	return values, nil
}
func parseAppSpec(form url.Values) (*appSpec, error) {
	p, ok := presetByKey(form.Get("preset"))
	a := &appSpec{Name: form.Get("name"), Preset: p.Key, Image: form.Get("image"), Secret: form.Get("secret"), Env: map[string]string{}}
	if !ok || !appName.MatchString(a.Name) || !validAppImage(a.Image) {
		return nil, fmt.Errorf("use a lowercase application name and explicit image tag or digest")
	}
	if form.Get("credential_mode") == "auto" {
		if p.SecretKeys == "" || !officialPresetImage(p.Key, a.Image) {
			return nil, fmt.Errorf("Automatic credentials require the recommended database or broker image")
		}
		a.CredentialMode = "auto"
		a.Secret = credentialSecret(a.Name)
	} else if form.Get("credential_mode") != "" && form.Get("credential_mode") != "existing" {
		return nil, fmt.Errorf("Choose a valid credential option")
	}
	if a.Secret != "" && !appSecretName.MatchString(a.Secret) {
		return nil, fmt.Errorf("invalid existing Kubernetes Secret name")
	}
	if p.SecretKeys != "" && a.Secret == "" {
		return nil, fmt.Errorf("an existing Kubernetes Secret is required for this template")
	}
	var e error
	for _, f := range []struct {
		key      string
		dst      *int
		min, max int
	}{
		{"port", &a.Port, 1, 65535}, {"replicas", &a.Replicas, 1, 8}, {"cpu", &a.CPU, 100, 32000}, {"memory", &a.Memory, 64, 65536}, {"storage", &a.Storage, 0, 500}, {"gpu", &a.GPU, 0, 4}, {"uid", &a.UID, 1, 65534},
	} {
		*f.dst, e = appInt(form, f.key, f.min, f.max)
		if e != nil {
			return nil, e
		}
	}
	if p.Key != "custom" {
		if a.Port != p.Port || a.GPU != 0 || (p.Storage > 0 && (a.Storage == 0 || a.Replicas != 1)) || (p.Storage == 0 && a.Storage != 0) {
			return nil, fmt.Errorf("template requires its default port and storage policy; use Custom for different settings")
		}
		if form.Get("command") != "" || form.Get("args") != "" {
			return nil, fmt.Errorf("command overrides are available for custom containers only")
		}
		if p.Key == "nginx" {
			a.UID = 101
		} else if p.Key == "nats" || p.Key == "memcached" {
			a.UID = 1000
		} else {
			a.UID = 999
		}
	} else {
		if a.Storage > 0 && a.Replicas != 1 {
			return nil, fmt.Errorf("persistent workloads are limited to one replica")
		}
		a.Command, e = appArray(form.Get("command"))
		if e != nil {
			return nil, e
		}
		a.Args, e = appArray(form.Get("args"))
		if e != nil {
			return nil, e
		}
	}
	raw := form.Get("env")
	if len(raw) > 4096 {
		return nil, fmt.Errorf("environment too large")
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		// Passwords are local Secret references, never form values.
		if !ok || !appEnv.MatchString(k) || !appClean(v, 512) || len(a.Env) >= 24 || strings.Contains(strings.ToUpper(k), "PASSWORD") || strings.Contains(strings.ToUpper(k), "TOKEN") || strings.Contains(strings.ToUpper(k), "SECRET") || strings.Contains(strings.ToUpper(k), "KEY") {
			return nil, fmt.Errorf("use non-secret KEY=value lines; store credentials in a Kubernetes Secret")
		}
		if _, dup := a.Env[k]; dup {
			return nil, fmt.Errorf("duplicate environment variable")
		}
		if p.Key != "custom" {
			return nil, fmt.Errorf("template environment is configured in its local Secret; use Custom for overrides")
		}
		a.Env[k] = v
	}
	return a, nil
}

func (s *Server) applicationRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /applications", s.applicationsPage)
	m.HandleFunc("POST /applications", s.applicationsAction)
	m.HandleFunc("POST /quickstart-ai/watch", s.aiWatchAction)
	m.HandleFunc("POST /api/v1/cluster-connectors/{id}/poll", s.applicationsPoll)
	m.HandleFunc("POST /api/v1/cluster-connectors/{id}/setup", s.clusterSetupReport)
	m.HandleFunc("POST /api/v1/cluster-connectors/{id}/pair", s.clusterPairRequest)
	m.HandleFunc("POST /api/v1/cluster-connectors/{id}/pair-status", s.clusterPairStatus)
	m.HandleFunc("GET /cluster-pair", s.clusterPairPage)
	m.HandleFunc("POST /cluster-pair", s.clusterPairApprove)
}
func (m *appManager) expire(c appConnector, now time.Time) appConnector {
	c.Fresh = now.Sub(c.Seen) < appFresh
	if now.Sub(c.Setup.Seen) >= clusterSetupTTL {
		c.Setup = clusterSetupProgress{}
	}
	if c.AIJob != nil && now.Sub(c.AIJobTime) > appJobTTL {
		c.AIJob = nil
		c.AILastResult = "Lifecycle operation expired; check reported state before retrying."
	}
	if c.Job != nil && now.Sub(c.JobTime) > appJobTTL {
		c.LastResult = "Operation expired; refresh actual cluster inventory before retrying."
		c.Job = nil
	}
	return c
}

// ConnectorCommand contains no credentials; the token is entered at a hidden local prompt.
func (v appView) ConnectorCommand() string {
	id := v.HostID
	if id == "" {
		id = v.Selected.ID
	}
	if v.GPUConnect {
		return "./deploy/connect-gpu.sh --connector-id " + sh(id) + " --controller " + sh(v.Issuer)
	}
	return "python3 deploy/cluster-apps.py --connector-id " + sh(id) + " --controller " + sh(v.Issuer) + " --gpu-inventory connect"
}

// LocalLaunchCommand binds the terminal assistant to the exact registration.
// Only public coordinates are passed through Make; pairing is approved in
// the controller and the credential stays in private local storage.
func (v appView) LocalLaunchCommand(prepareGPU bool) string {
	id := v.HostID
	if id == "" {
		id = v.Selected.ID
	}
	mode := "cluster"
	if v.AIConnect {
		mode = "ai-cluster"
	}
	if v.GPUConnect {
		mode = "gpu"
	}
	target := "provision-local"
	if prepareGPU && v.GPUConnect {
		target = "provision-local-gpu"
	}
	// Escape Make expansion as well as shell quoting.
	coord := func(s string) string { return sh(strings.ReplaceAll(s, "$", "$$")) }
	command := "make " + target + " CONNECTOR=" + coord(id) + " CONTROLLER=" + coord(v.Issuer) + " MODE=" + mode

	return command
}

// Reuse a registration initially requested for an existing cluster for a local GPU workspace.
func (v appView) LocalGPULaunchCommand(prepareGPU bool) string {
	v.GPUConnect = true
	return v.LocalLaunchCommand(prepareGPU)
}

// LocalSetupURL contains registration coordinates only; the token is never in a URL.
func (v appView) LocalSetupURL() string {
	id := v.HostID
	if id == "" {
		id = v.Selected.ID
	}
	mode := "cluster"
	if v.AIConnect {
		mode = "ai-cluster"
	}
	if v.GPUConnect {
		mode = "gpu"
	}
	return localSetupURL(id, v.Issuer, mode)
}

// Local browser operations must remain on the management computer, not the
// controller's LAN/mDNS listener. The controller origin itself is preserved
// verbatim for HTTPS pairing and subsequent activation/return links.
func localSetupURL(id, issuer, mode string) string {
	q := url.Values{"connector": {id}, "controller": {issuer}, "mode": {mode}}
	return "http://127.0.0.1:8765/?" + q.Encode()
}

func (s *Server) applicationView(r *http.Request) appView {
	v := appView{Layout: s.layout(r, "Applications", "applications"), Presets: appPresets, Issuer: s.idp.Issuer, ZDR: s.settings.ZeroDataRetention}
	v.AIDraft = aiDraft(r.URL.Query().Get("draft")).Encode()
	v.AIConnect = r.URL.Query().Get("intent") == "private-ai"
	v.GPUConnect = r.URL.Query().Get("setup") == "gpu"
	v.NewConnection = r.URL.Query().Get("new") == "1"
	v.RegisterName = r.URL.Query().Get("cluster")
	if !appLabel.MatchString(v.RegisterName) || len(v.RegisterName) > 55 || (v.GPUConnect && v.RegisterName == "tunnelbun-gpu") {
		v.RegisterName = ""
	}
	selectedImage := r.URL.Query().Get("image")
	presetKey := r.URL.Query().Get("preset")
	if validAppImage(selectedImage) {
		v.Image = selectedImage
		presetKey = cataloguePreset(selectedImage)
	}
	p, ok := presetByKey(presetKey)
	if !ok {
		p = appPresets[0]
	}
	v.Preset = p
	if v.Image == "" {
		v.Image = p.Image
	}
	d := s.store.Snapshot()
	s.apps.mu.Lock()
	defer s.apps.mu.Unlock()
	for id, h := range d.ExecutionHosts {
		if !strings.HasPrefix(h.Name, "kube-") {
			continue
		}
		c := s.apps.expire(s.apps.connectors[id], time.Now())
		c.ID, c.Name, c.Revoked = id, strings.TrimPrefix(h.Name, "kube-"), h.Revoked
		c.PairPending = s.store.ClusterPairPending(id)
		restoreAIWatches(&c, s.store.AIWorkspaceNames(id))
		if !c.Fresh && c.Setup.Phase == "" && h.ClusterSetup.Valid() {
			c.Setup = clusterSetupProgress{Phase: h.ClusterSetup.Phase, Status: h.ClusterSetup.Status, Historical: true}
		}
		if h.Revoked {
			c.Fresh = false
			c.Job = nil
			c.Setup = clusterSetupProgress{}
		}
		if s.apps.connectors != nil {
			s.apps.connectors[id] = c
		}
		v.Connectors = append(v.Connectors, c)
		if id == r.URL.Query().Get("connector") {
			v.Selected = c
		}
	}
	if v.Selected.ID == "" && r.URL.Query().Get("connector") == "" && r.URL.Query().Get("cluster") == "" {
		active := []appConnector{}
		for _, c := range v.Connectors {
			if !c.Revoked {
				active = append(active, c)
			}
		}
		if len(active) == 1 {
			v.Selected = active[0]
		}
	}
	for _, n := range d.Nodes {
		if n.Revoked {
			continue
		}
		dev := meshDevice{n.ID, n.Name, n.IP, n.Network}
		if !n.Static {
			v.MeshDevices = append(v.MeshDevices, dev)
		}
		if host, ok := meshNode(d, v.Selected.MeshNode, v.Selected.MeshIP); ok && n.Network == host.Network && n.ID != host.ID {
			v.MeshPeers = append(v.MeshPeers, dev)
		}
	}
	sort.Slice(v.MeshDevices, func(i, j int) bool { return v.MeshDevices[i].Name < v.MeshDevices[j].Name })
	sort.Slice(v.MeshPeers, func(i, j int) bool { return v.MeshPeers[i].Name < v.MeshPeers[j].Name })
	v.Selected.Apps = append([]appReport(nil), v.Selected.Apps...)
	for i := range v.Selected.Apps {
		a := &v.Selected.Apps[i]
		if p, ok := v.Selected.Publications[a.Name]; ok {
			a.Mesh = &meshDisplay{p.DNS, p.IP, p.Port, len(meshAllowed(d, p)), !v.ZDR && v.Selected.MeshReady[p.ID] && time.Since(v.Selected.Seen) < meshLeaseSeconds*time.Second && meshApp(v.Selected, p) && len(meshAllowed(d, p)) > 0}
		}
	}
	sort.Slice(v.Connectors, func(i, j int) bool { return v.Connectors[i].Name < v.Connectors[j].Name })
	if v.RegisterName == "" {
		base := "local-cluster"
		if v.GPUConnect {
			base = "tunnelbun-gpu"
		}
		names := map[string]bool{}
		for _, c := range v.Connectors {
			if !c.Revoked {
				names[c.Name] = true
			}
		}
		v.RegisterName = base
		for i := 2; names[v.RegisterName]; i++ {
			v.RegisterName = base + "-" + strconv.Itoa(i)
		}
	}
	return v
}
func (s *Server) applicationsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	v := s.applicationView(r)
	if v.AIConnect {
		v.Layout = s.layout(r, "Connect Kubernetes for Private AI", "ai-quickstart")
		for _, c := range s.guidedClusters(s.store.Snapshot()) {
			if c.ID == v.Selected.ID {
				v.AIEligible = true
				break
			}
		}
		renderHTML(w, "ai-connect.html", v, 200)
		return
	}
	// Explicit public lookup, outside the connector mutex. Offline presets remain usable.
	if !v.ZDR && v.Selected.ID != "" && v.Selected.Fresh && v.Selected.Healthy && v.Selected.Job == nil {
		v.Search = strings.TrimSpace(r.URL.Query().Get("search"))
		v.Repo = r.URL.Query().Get("repo")
		if v.Search != "" || v.Repo != "" {
			if !s.allowRateRequest("image-catalogue:"+v.User, 15) {
				v.RegistryError = "Too many registry requests; try again shortly."
			} else {
				var err error
				if v.Repo != "" {
					v.ImageTags, err = hubTags(r.Context(), v.Repo)
				} else {
					v.ImageRepos, err = searchHub(r.Context(), v.Search)
				}
				if err != nil {
					v.RegistryError = "Docker Hub lookup unavailable. Use a built-in template or enter a tagged image manually."
				}
			}
		}
	}
	v.Inventory = s.computeFromApplications(v)
	renderHTML(w, "applications.html", v, 200)
}
func (s *Server) applicationsAction(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.post(w, r)
	if !ok {
		return
	}
	action := r.PostForm.Get("action")
	if action == "register" {
		name := r.PostForm.Get("name")
		if !s.secure || !appLabel.MatchString(name) || len(name) > 55 {
			fail(w, 400)
			return
		}
		h, _, e := s.store.RegisterPairableCluster("kube-"+name, sess.Username)
		if e != nil {
			apiError(w, e)
			return
		}
		v := s.applicationView(r)
		v.HostID = h.ID
		v.AIDraft = aiDraft(r.PostForm.Get("draft")).Encode()
		v.GPUConnect = r.PostForm.Get("setup") == "gpu"
		w.Header().Set("Cache-Control", "no-store")
		for _, c := range v.Connectors {
			if c.ID == h.ID {
				v.Selected = c
				break
			}
		}
		if r.PostForm.Get("intent") == "private-ai" {
			v.AIConnect = true
			v.Layout = s.layout(r, "Connect Kubernetes for Private AI", "ai-quickstart")
			w.Header().Set("Cache-Control", "no-store")
			renderHTML(w, "ai-connect.html", v, 200)
			return
		}
		renderHTML(w, "applications.html", v, 200)
		return
	}
	id := r.PostForm.Get("connector")
	d := s.store.Snapshot()
	h, ok := d.ExecutionHosts[id]
	if !ok || h.Revoked || !strings.HasPrefix(h.Name, "kube-") {
		s.browserProblem(w, r, "Connection unavailable", "The selected connection is no longer active. Return to Applications, refresh the list and select an available connection.", "/applications")
		return
	}
	if action == "legacy-token" {
		if !s.secure {
			fail(w, 403)
			return
		}
		token, err := s.store.IssueLegacyClusterToken(id, sess.Username)
		if err != nil {
			apiError(w, err)
			return
		}
		v := s.applicationView(r)
		v.HostID, v.Token = id, token
		v.GPUConnect = r.PostForm.Get("setup") == "gpu"
		w.Header().Set("Cache-Control", "no-store")
		renderHTML(w, "cluster-legacy-token.html", v, 200)
		return
	}
	if action == "publish" || action == "unpublish" {
		s.applicationMeshAction(w, r, sess.Username, id, action)
		return
	}
	back := "/applications?connector=" + url.QueryEscape(id)
	if action == "revoke" {
		if e := s.store.RevokeExecutionHost(id, sess.Username); e != nil {
			apiError(w, e)
			return
		}
		s.apps.mu.Lock()
		delete(s.apps.connectors, id)
		s.apps.mu.Unlock()
		http.Redirect(w, r, "/applications", 303)
		return
	}
	_, e := s.queueApplication(id, action, sess.Username, r.PostForm)
	if e != nil {
		if errors.Is(e, core.ErrDenied) {
			s.browserProblem(w, r, "Blocked by your retention policy", "Generic Kubernetes application changes are disabled by controller ZDR policy. Use the dedicated Private AI setup for compatible workloads.", "/quickstart-ai")
		} else if action == "create" && errors.Is(e, core.ErrInvalid) {
			q := r.URL.Query()
			q.Set("connector", id)
			q.Set("preset", r.PostForm.Get("preset"))
			r.URL.RawQuery = q.Encode()
			v := s.applicationView(r)
			v.Layout.Error = e.Error()
			v.Draft = r.PostForm
			v.Inventory = s.computeFromApplications(v)
			renderHTML(w, "applications.html", v, 400)
		} else {
			apiError(w, e)
		}
		return
	}
	http.Redirect(w, r, back, 303)
}

// queueApplication is shared by browser, REST and MCP. Its returned job is a
// queue receipt, not a claim that the connector completed a deployment.
func (s *Server) queueApplication(id, action, actor string, form url.Values) (any, error) {
	if s.settings.ZeroDataRetention {
		return nil, core.ErrDenied
	}
	s.apps.mu.Lock()
	defer s.apps.mu.Unlock()
	h, ok := s.store.Snapshot().ExecutionHosts[id]
	if !ok || h.Revoked || !strings.HasPrefix(h.Name, "kube-") {
		return nil, core.ErrDenied
	}
	c := s.apps.expire(s.apps.connectors[id], time.Now())
	if !c.Fresh || !c.Healthy || c.Job != nil {
		return nil, core.ErrConflict
	}
	name := form.Get("name")
	if !appName.MatchString(name) {
		return nil, core.ErrInvalid
	}
	var found *appReport
	for _, a := range c.Apps {
		if a.Name == name {
			copy := a
			found = &copy
			break
		}
	}
	j := &appJob{Action: action, Name: name}
	var e error
	switch action {
	case "create":
		if found != nil {
			e = fmt.Errorf("That application name is already in use. Choose another name.")
		} else if len(c.Apps) >= 32 {
			e = fmt.Errorf("This connector has reached its 32 application limit.")
		} else {
			j.Spec, e = parseAppSpec(form)
		}
		if e == nil && j.Spec.CredentialMode == "auto" && !c.Diagnostic.GenerateCredentials {
			e = fmt.Errorf("Enable generated credentials on this connector first, or select an existing Secret")
		}
	case "scale", "image", "restart", "delete":
		if found == nil || found.UID != form.Get("uid") {
			return nil, core.ErrConflict
		}
		j.UID = found.UID
		switch action {
		case "scale":
			j.Replicas, e = appInt(form, "replicas", 0, 8)
			if found.Storage > 0 && j.Replicas > 1 {
				e = fmt.Errorf("persistent workloads support only one replica")
			}
		case "image":
			j.Image = form.Get("image")
			if !validAppImage(j.Image) {
				e = fmt.Errorf("provide an explicit image tag or digest")
			}
		case "delete":
			if form.Get("confirm") != name {
				e = fmt.Errorf("type the application name to confirm removal")
			}
		}
	default:
		return nil, core.ErrInvalid
	}
	if e != nil {
		return nil, fmt.Errorf("%w: %s", core.ErrInvalid, e)
	}
	j.ID, e = core.Secret()
	if e != nil {
		return nil, e
	}
	if e = s.store.AuditClusterApplication(id, action, name, actor); e != nil {
		return nil, e
	}
	if action == "delete" || (action == "scale" && j.Replicas == 0) {
		delete(c.Publications, name)
	}
	c.Job, c.JobTime, c.Delivered = j, time.Now(), false
	c.LastResult = "Operation queued."
	s.apps.connectors[id] = c
	return map[string]any{"queued": true, "job_id": j.ID, "connector": id, "name": name, "action": action}, nil
}

func (s *Server) applicationsPoll(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.secure || !s.store.ActivateLegacyCluster(id, bearer(r)) {
		fail(w, 403)
		return
	}
	if !s.allowRateRequest("cluster:"+id, 60) {
		fail(w, 429)
		return
	}
	var p appPoll
	if !decode(r, &p) || !appLabel.MatchString(p.Cluster) || !appName.MatchString(p.Namespace) || !strings.HasPrefix(p.Namespace, "tb-") || len(p.Apps) > 32 {
		fail(w, 400)
		return
	}
	if len(p.AIStatus) > 8 || (p.AIResult != nil && (len(p.AIResult.ID) != 43 || (p.AIResult.Status != "applied" && p.AIResult.Status != "failed"))) {
		fail(w, 400)
		return
	}
	aiSeen := map[string]bool{}
	for _, a := range p.AIStatus {
		if !validAIStatus(a) || aiSeen[a.Namespace] {
			fail(w, 400)
			return
		}
		aiSeen[a.Namespace] = true
	}
	seen := map[string]bool{}
	for _, a := range p.Apps {
		if !validAppReport(a) || seen[a.Name] {
			fail(w, 400)
			return
		}
		seen[a.Name] = true
	}
	if !p.GPUInventory.Valid() || !validDiagnostic(p.Diagnostic) || (p.Result != nil && (len(p.Result.ID) != 43 || (p.Result.Status != "applied" && p.Result.Status != "failed") || (p.Result.Code != "" && appDiagnostics[p.Result.Code] == ""))) {
		fail(w, 400)
		return
	}
	if len(p.MeshReady) > maxMeshPublications || (p.MeshNode == "") != (p.MeshIP == "") {
		fail(w, 400)
		return
	}
	if err := s.reconcileAccess(); err != nil {
		apiError(w, err)
		return
	}
	d := s.store.Snapshot()
	if p.MeshNode != "" {
		if _, ok := meshNode(d, p.MeshNode, p.MeshIP); !ok {
			p.MeshNode, p.MeshIP = "", ""
			p.MeshReady = nil
		}
	}
	s.apps.mu.Lock()
	defer s.apps.mu.Unlock()
	if !s.store.ClusterConnectorAuthorized(id, bearer(r)) {
		fail(w, 403)
		return
	}
	if s.apps.connectors == nil {
		s.apps.connectors = map[string]appConnector{}
	}
	c := s.apps.expire(s.apps.connectors[id], time.Now())
	if c.Namespace != "" && (c.Namespace != p.Namespace || c.Cluster != p.Cluster) {
		fail(w, 409)
		return
	}
	c.ID, c.Cluster, c.Namespace, c.Seen, c.Healthy, c.Fresh = id, p.Cluster, p.Namespace, time.Now(), p.Healthy, true
	c.Diagnostic = p.Diagnostic
	c.GPUInventory = p.GPUInventory
	if !p.Healthy {
		c.GPUInventory = gpuInventory{}
	}
	if p.Healthy {
		c.Setup = clusterSetupProgress{}
		c.LastHealthy = time.Now()
	}
	c.MeshNode, c.MeshIP = p.MeshNode, p.MeshIP
	if p.MeshNode != "" {
		for name, pub := range c.Publications {
			if pub.Node != p.MeshNode || pub.IP != p.MeshIP {
				delete(c.Publications, name)
			}
		}
	}
	c.MeshReady = map[string]bool{}
	for _, lease := range p.MeshReady {
		if len(lease) == 43 {
			c.MeshReady[lease] = true
		}
	}
	if p.Healthy {
		// Remove publications whose deployment identity no longer exists.
		for name, pub := range c.Publications {
			exists := false
			for _, a := range p.Apps {
				if a.Name == name && a.UID == pub.UID && a.Port == pub.Target {
					exists = true
					break
				}
			}
			if !exists {
				delete(c.Publications, name)
			}
		}
	}
	sort.Slice(p.Apps, func(i, j int) bool { return p.Apps[i].Name < p.Apps[j].Name })
	if p.Healthy {
		c.Apps = p.Apps
	}
	if p.Result != nil && c.Job != nil && c.Delivered && c.Job.ID == p.Result.ID {
		if p.Result.Status == "applied" {
			c.LastResult = "Operation accepted by Kubernetes; check actual readiness."
		} else {
			c.LastResult = "Operation failed or partially applied. Inspect local connector diagnostics and inventory."
			if msg := appDiagnostics[p.Result.Code]; msg != "" {
				c.LastResult += " " + msg
			}
		}
		c.Job = nil
	}
	var job *appJob
	if c.Job != nil && !c.Delivered && c.Healthy && !s.settings.ZeroDataRetention {
		job = c.Job
		c.Delivered = true
		// Once delivered, never replay an ambiguous mutation.
		c.LastResult = "Operation dispatched; awaiting connector report."
	}
	restoreAIWatches(&c, s.store.AIWorkspaceNames(id))
	aiJob := syncAIStatus(&c, p, s.settings.ZeroDataRetention)
	s.apps.connectors[id] = c
	writeJSON(w, map[string]any{"ai_watch": watchNames(c), "ai_job": aiJob, "job": job, "cluster": p.Cluster, "namespace": p.Namespace, "mesh_leases": meshLeases(d, c, s.settings.ZeroDataRetention), "mesh_lease_seconds": meshLeaseSeconds})
}
