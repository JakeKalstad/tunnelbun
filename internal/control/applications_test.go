package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"tunnelbun/internal/core"
	"tunnelbun/internal/testfixture"
)

func TestApplicationSpecValidation(t *testing.T) {
	f := url.Values{"preset": {"postgres"}, "name": {"test-db"}, "image": {"postgres:17"}, "port": {"5432"}, "replicas": {"1"}, "cpu": {"1000"}, "memory": {"1024"}, "storage": {"10"}, "gpu": {"0"}, "uid": {"999"}, "secret": {"my-creds"}}
	if a, e := parseAppSpec(f); e != nil || a.Storage != 10 {
		t.Fatal(a, e)
	}
	f.Set("replicas", "2")
	if _, e := parseAppSpec(f); e == nil {
		t.Fatal("stateful replicas")
	}
	f.Set("replicas", "1")
	f.Del("secret")
	if _, e := parseAppSpec(f); e == nil {
		t.Fatal("missing password secret")
	}
	f.Set("preset", "custom")
	f.Set("storage", "0")
	f.Set("env", "API_TOKEN=secret")
	if _, e := parseAppSpec(f); e == nil {
		t.Fatal("secret in form")
	}
	f.Set("env", "MODE=test")
	f.Set("command", `["/app/server"]`)
	if _, e := parseAppSpec(f); e != nil {
		t.Fatal(e)
	}
	f.Set("image", "postgres")
	if _, e := parseAppSpec(f); e == nil {
		t.Fatal("implicit latest")
	}
}

func TestApplicationConnectorAndLifecycle(t *testing.T) {
	dir := t.TempDir()
	st, e := testfixture.OpenNetworks(filepath.Join(dir, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	pw := filepath.Join(dir, "pw")
	if e = os.WriteFile(pw, []byte("a-long-test-password"), 0600); e != nil {
		t.Fatal(e)
	}
	ids := testIdentity(t, filepath.Join(dir, "identity.json"), pw)
	if e = ids.AddUser("admin", "ordinary", "", "", "a-long-test-password"); e != nil {
		t.Fatal(e)
	}
	enroll := func(name, network string, key byte) core.JoinResponse {
		n, err := st.EnrollAuthorized(network, "admin", core.JoinRequest{Name: name, PublicKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{key}, 32)), Endpoint: "192.168.1.20:51820"}, false)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	host := enroll("host", "home", 1)
	client := enroll("client", "home", 2)
	otherClient := enroll("other", "kubernetes", 3)
	if err := st.SetGateway("home", host.ID, "", "admin", true); err != nil {
		t.Fatal(err)
	}
	snapshot := st.Snapshot()
	hostIP, clientIP := snapshot.Nodes[host.ID].IP, snapshot.Nodes[client.ID].IP
	handler, e := newServer(context.Background(), st, Settings{BaseURL: "https://controller.local:8443", IdentityStore: ids})
	if e != nil {
		t.Fatal(e)
	}
	req := func(method, path, body, token string, c *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://controller.local:8443"+path, strings.NewReader(body))
		if c != nil {
			r.AddCookie(c)
		}
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
			r.Header.Set("Content-Type", "application/json")
		} else {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	csrfRE := regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	login := func(user string) (*http.Cookie, string) {
		w := req("GET", "/login", "", "", nil)
		csrf := csrfRE.FindStringSubmatch(w.Body.String())[1]
		w = req("POST", "/login", url.Values{"username": {user}, "password": {"a-long-test-password"}, "csrf": {csrf}}.Encode(), "", w.Result().Cookies()[0])
		for _, c := range w.Result().Cookies() {
			if c.Name == "tunnelbun_session" && c.Value != "" {
				return c, csrfRE.FindStringSubmatch(req("GET", "/my-devices", "", "", c).Body.String())[1]
			}
		}
		t.Fatal("login failed")
		return nil, ""
	}
	admin, csrf := login("admin")
	ordinary, ocsrf := login("ordinary")
	if w := req("GET", "/applications", "", "", ordinary); w.Code != 403 {
		t.Fatal("ordinary inventory", w.Code)
	}
	if w := req("POST", "/applications", url.Values{"csrf": {ocsrf}, "action": {"register"}, "name": {"bad"}}.Encode(), "", ordinary); w.Code != 403 {
		t.Fatal("ordinary register", w.Code)
	}
	w := req("POST", "/applications", url.Values{"csrf": {csrf}, "action": {"register"}, "name": {"dev"}}.Encode(), "", admin)
	if w.Code != 200 {
		t.Fatal("register", w.Code, w.Body.String())
	}
	creds := regexp.MustCompile(`readonly value="([A-Za-z0-9_-]{43})"`).FindAllStringSubmatch(w.Body.String(), -1)
	if len(creds) != 1 {
		t.Fatal("registration must display only public connection ID")
	}
	id := creds[0][1]
	if !strings.Contains(w.Body.String(), "--connector-id") || !strings.Contains(w.Body.String(), "--gpu-inventory connect") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("registration did not provide scoped uncached instructions")
	}
	w = req("POST", "/applications", url.Values{"csrf": {csrf}, "connector": {id}, "action": {"legacy-token"}}.Encode(), "", admin)
	creds = regexp.MustCompile(`readonly value="([A-Za-z0-9_-]{43})"`).FindAllStringSubmatch(w.Body.String(), -1)
	if w.Code != 200 || len(creds) != 2 {
		t.Fatal("explicit legacy token", w.Code)
	}
	token := creds[1][1]
	setupPath := "/api/v1/cluster-connectors/" + id + "/setup"
	for _, test := range []struct {
		body, token string
		code        int
	}{
		{`{"phase":"namespace","status":"running"}`, strings.Repeat("x", 43), 403},
		{`{"phase":"namespace","status":"running","namespace":"sensitive"}`, token, 400},
		{`{"phase":"shell","status":"running"}`, token, 400},
		{`{"phase":"namespace","status":"running"}`, token, 200},
	} {
		if got := req("POST", setupPath, test.body, test.token, nil); got.Code != test.code {
			t.Fatal("setup report", got.Code, got.Body.String())
		}
	}
	if got := req("GET", "/applications?connector="+id, "", "", admin); got.Code != 200 ||
		!strings.Contains(got.Body.String(), "Creating dedicated Kubernetes namespaces") ||
		strings.Contains(got.Body.String(), token) {
		t.Fatal("setup progress is missing or credential leaked", got.Code)
	}
	if got := req("GET", "/applications?connector="+id, "", "", ordinary); got.Code != 403 {
		t.Fatal("setup progress visible to non-admin", got.Code)
	}

	path := "/api/v1/cluster-connectors/" + id + "/poll"
	poll := func(p appPoll, tok string, status int) *appJob {
		b, _ := json.Marshal(p)
		w := req("POST", path, string(b), tok, nil)
		if w.Code != status {
			t.Fatal("poll", w.Code, w.Body.String())
		}
		var v struct{ Job *appJob }
		if status == 200 && json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatal("decode")
		}
		return v.Job
	}
	p := appPoll{Cluster: "kind-dev", Namespace: "tb-apps", Healthy: true, Diagnostic: appDiagnostic{Context: "kind-dev", Endpoint: "https://127.0.0.1:6443", GenerateCredentials: true}, MeshNode: host.ID, MeshIP: hostIP}
	poll(p, strings.Repeat("x", 43), 403)
	poll(p, token, 200)
	if got := req("GET", "/applications?connector="+id, "", "", admin); strings.Contains(got.Body.String(), "Local setup progress") {
		t.Fatal("healthy report should replace setup progress")
	}
	// Mock both public catalogue services before loading the first screen.
	t.Setenv("TUNNELBUN_AI_PIPKIN_IMAGES", "")
	oldAIHTTP := aiHTTP
	pipkinCatalogueCache.Lock()
	pipkinCatalogueCache.until = time.Time{}
	pipkinCatalogueCache.choices = nil
	pipkinCatalogueCache.Unlock()
	defer func() {
		aiHTTP = oldAIHTTP
		pipkinCatalogueCache.Lock()
		pipkinCatalogueCache.until = time.Time{}
		pipkinCatalogueCache.choices = nil
		pipkinCatalogueCache.Unlock()
	}()
	digest := "sha256:" + strings.Repeat("c", 64)
	aiHTTP = &http.Client{Transport: hubTestTransport(func(r *http.Request) (*http.Response, error) {
		h := make(http.Header)
		var result string
		switch r.URL.Host + r.URL.Path {
		case "ghcr.io/token":
			result = `{"token":"public-pull-token"}`
		case "ghcr.io/v2/jakekalstad/pipkin/tags/list":
			result = `{"name":"jakekalstad/pipkin","tags":["latest","v0.9.0","v0.22.0","v0.23.0-rc.1"]}`
		case "ghcr.io/v2/jakekalstad/pipkin/manifests/v0.22.0":
			h.Set("Docker-Content-Digest", digest)
		case "huggingface.co/api/models/Qwen/Qwen3-0.6B", "huggingface.co/api/models/Qwen/Qwen3-0.6B/revision/" + strings.Repeat("a", 40):
			result = `{"id":"Qwen/Qwen3-0.6B","sha":"` + strings.Repeat("a", 40) + `","pipeline_tag":"text-generation","gated":false,"siblings":[{"rfilename":"model.safetensors","size":1200000000}]}`
		default:
			t.Fatal("Unexpected external request", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(result)), Header: h}, nil
	})}
	// Old network/target links must not fall back to the manual form.
	for _, route := range []string{"/quickstart-ai", "/quickstart-ai?connector=" + id, "/quickstart-ai?target=cluster-local"} {
		w = req("GET", route, "", "", admin)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Search Hugging Face") ||
			strings.Contains(w.Body.String(), "Advanced Private AI deployment") {
			t.Fatal("canonical Private AI", route, w.Code)
		}
	}
	w = req("GET", "/quickstart-ai?network=home&target=network", "", "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Opened from") ||
		strings.Contains(w.Body.String(), "Advanced Private AI deployment") ||
		strings.Contains(w.Body.String(), "Search Hugging Face") {
		t.Fatal("network hint implicitly selected unrelated local cluster", w.Code)
	}
	w = req("GET", "/quickstart-ai?legacy=1&target=network&network=home", "", "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Advanced Private AI deployment") ||
		!strings.Contains(w.Body.String(), "NVIDIA GPU UUID") {
		t.Fatal("native advanced mode missing", w.Code)
	}
	w = req("GET", "/applications?intent=private-ai&connector="+id, "", "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Continue to Private AI") ||
		!strings.Contains(w.Body.String(), "/quickstart-ai?connector="+id) ||
		strings.Contains(w.Body.String(), "Deploy PostgreSQL") {
		t.Fatal("AI connection return", w.Code)
	}
	if w = req("GET", "/applications?intent=private-ai", "", "", ordinary); w.Code != 403 {
		t.Fatal("AI connection accessible to ordinary user", w.Code)
	}
	w = req("GET", "/quickstart-ai?guided=1&connector="+id, "", "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Search Hugging Face") || !strings.Contains(w.Body.String(), "kind-dev") || !strings.Contains(w.Body.String(), `value="ghcr.io/jakekalstad/pipkin:v0.22.0" selected`) || strings.Contains(w.Body.String(), "v0.23.0-rc.1") {
		t.Fatal("guided AI screen", w.Code, w.Body.String())
	}
	if w = req("GET", "/quickstart-ai?guided=1&connector="+id, "", "", ordinary); w.Code != 403 {
		t.Fatal("ordinary private AI", w.Code)
	}
	review := url.Values{"guided": {"1"}, "connector": {id}, "preview": {"1"}, "name": {"ai-review"}, "model": {"Qwen/Qwen3-0.6B"}, "retention": {"zdr"}, "image_override": {"vllm/vllm-openai@sha256:" + strings.Repeat("b", 64)}, "pipkin_ref": {"ghcr.io/jakekalstad/pipkin:v0.22.0"}}
	// Explicit zero resources is a hard block, not an unknown legacy report.
	p.GPUInventory = gpuInventory{State: "reported"}
	poll(p, token, 200)
	w = req("GET", "/gpu-setup?connector="+id, "", "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "GPU setup needed") || !strings.Contains(w.Body.String(), "kind-dev") || !strings.Contains(w.Body.String(), "enable-reporting") {
		t.Fatal("GPU onboarding", w.Code, w.Body.String())
	}
	w = req("GET", "/quickstart-ai?"+review.Encode(), "", "", admin)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "No ready NVIDIA GPU resources") || strings.Contains(w.Body.String(), "AI_GPU_CHECK") {
		t.Fatal("GPU gate", w.Code, w.Body.String())
	}
	if w = req("GET", "/gpu-setup?connector="+id, "", "", ordinary); w.Code != 403 {
		t.Fatal("GPU setup exposed to non-admin", w.Code)
	}
	p.GPUInventory = gpuInventory{State: "reported", Total: 1, Ready: 1, Nodes: 1}
	poll(p, token, 200)
	w = req("GET", "/gpu-setup?connector="+id, "", "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "GPU registered") {
		t.Fatal("GPU status", w.Code, w.Body.String())
	}
	w = req("GET", "/quickstart-ai?"+review.Encode(), "", "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Confirm deployment") || strings.Contains(w.Body.String(), "AI_GPU_CHECK") {
		t.Fatal("review screen", w.Code, w.Body.String())
	}
	review.Set("confirm", "1")
	review.Set("reviewed", "1")
	review.Set("revision", strings.Repeat("a", 40))
	w = req("GET", "/quickstart-ai?"+review.Encode(), "", "", admin)
	if w.Code != 400 || strings.Contains(w.Body.String(), "AI_GPU_CHECK") {
		t.Fatal("mutable tag passed confirmation", w.Code)
	}
	review.Set("pipkin_override", officialPipkin+"@"+digest)
	review.Set("reviewed", "1")
	review.Set("revision", strings.Repeat("a", 40))
	w = req("GET", "/quickstart-ai?"+review.Encode(), "", "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "AI_GPU_CHECK") || !strings.Contains(w.Body.String(), "Track live deployment status") {
		t.Fatal("confirmed deployment", w.Code, w.Body.String())
	}
	review.Set("csrf", csrf)
	w = req("POST", "/quickstart-ai/confirm", review.Encode(), "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "AI_GPU_CHECK") {
		t.Fatal("POST confirmation", w.Code, w.Body.String())
	}
	w = req("GET", "/quickstart-ai?guided=1&mode=manage&connector="+id, "", "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "<h3>ai-review</h3>") {
		t.Fatal("automatic tracking", w.Code, w.Body.String())
	}
	watchForm := url.Values{"csrf": {csrf}, "connector": {id}, "namespace": {"ai-test"}, "action": {"watch"}}
	if w = req("POST", "/quickstart-ai/watch", watchForm.Encode(), "", admin); w.Code != 303 {
		t.Fatal("watch", w.Code)
	}
	p.AIStatus = []aiStatus{{Namespace: "ai-test", Phase: "ready", Mode: "standard", PipkinImage: officialPipkin + "@sha256:" + strings.Repeat("d", 64)}}
	poll(p, token, 200)
	w = req("GET", "/quickstart-ai?guided=1&connector="+id+"&manage=ai-test&versions=1", "", "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Apply reviewed version locally") || !strings.Contains(w.Body.String(), "Roll back to the previous image") {
		t.Fatal("version review", w.Code, w.Body.String())
	}
	p.AIStatus[0].Mode = "zdr"
	poll(p, token, 200)
	w = req("GET", "/quickstart-ai?guided=1&connector="+id+"&manage=ai-test&versions=1", "", "", admin)
	if w.Code != 200 || strings.Contains(w.Body.String(), "Apply reviewed version locally") || !strings.Contains(w.Body.String(), "Deploy a fresh ZDR session") {
		t.Fatal("strict version review", w.Code, w.Body.String())
	}
	poll(p, token, 200)
	w = req("GET", "/quickstart-ai?guided=1&connector="+id+"&manage=ai-test", "", "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Kubernetes reports all required containers ready") {
		t.Fatal("live status", w.Code, w.Body.String())
	}
	watchForm.Set("action", "stop")
	if w = req("POST", "/quickstart-ai/watch", watchForm.Encode(), "", admin); w.Code != 303 {
		t.Fatal("stop", w.Code)
	}
	body, _ := json.Marshal(p)
	w = req("POST", path, string(body), token, nil)
	var aiReply struct {
		AIJob *aiControlJob `json:"ai_job"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &aiReply) != nil || aiReply.AIJob == nil || aiReply.AIJob.Action != "stop" {
		t.Fatal("AI stop dispatch", w.Code, w.Body.String())
	}
	p.AIResult = &appResult{ID: aiReply.AIJob.ID, Status: "applied"}
	poll(p, token, 200)
	p.AIResult = nil
	p.AIStatus = nil
	// Wrong scope is rejected even with a valid credential.
	other := p
	other.Namespace = "tb-other"
	poll(other, token, 409)
	f := url.Values{"csrf": {csrf}, "connector": {id}, "action": {"create"}, "preset": {"postgres"}, "name": {"db"}, "image": {"postgres:17"}, "port": {"5432"}, "replicas": {"1"}, "cpu": {"1000"}, "memory": {"1024"}, "storage": {"10"}, "gpu": {"0"}, "uid": {"999"}, "secret": {"db-creds"}}
	w = req("GET", "/applications?connector="+id, "", "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Deploy PostgreSQL") || strings.Contains(w.Body.String(), token) {
		t.Fatal("application page", w.Code, w.Body.String())
	}
	f.Set("credential_mode", "auto")
	f.Del("secret")
	f.Set("image", "other/postgres:17")
	w = req("POST", "/applications", f.Encode(), "", admin)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "Automatic credentials require") || !strings.Contains(w.Body.String(), "other/postgres:17") {
		t.Fatal("inline validation", w.Code)
	}
	f.Set("image", "postgres:17")

	w = req("POST", "/applications", f.Encode(), "", admin)
	if w.Code != 303 {
		t.Fatal("queue", w.Code, w.Body.String())
	}
	job := poll(p, token, 200)
	if job == nil || job.Spec == nil || job.Spec.Name != "db" || job.Spec.Secret != "tb-db-credentials" || job.Spec.CredentialMode != "auto" {
		t.Fatal("missing operation", job)
	}
	if next := poll(p, token, 200); next != nil {
		t.Fatal("operation replay")
	}
	p.Apps = []appReport{{Name: "db", Preset: "postgres", Image: "postgres:17", UID: "deployment-uid", Port: 5432, Replicas: 1, Ready: 1, Storage: 10, Service: true}}
	p.Result = &appResult{ID: job.ID, Status: "applied"}
	poll(p, token, 200)
	p.Result = nil
	w = req("GET", "/applications?connector="+id, "", "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "tb-db.tb-apps.svc:5432") {
		t.Fatal("inventory", w.Code, w.Body.String())
	}
	publish := url.Values{"csrf": {csrf}, "connector": {id}, "action": {"publish"}, "name": {"db"}, "uid": {"deployment-uid"}, "mesh_port": {"15432"}, "device": {otherClient.ID}}
	if w = req("POST", "/applications", publish.Encode(), "", admin); w.Code != 400 {
		t.Fatal("cross-network grant accepted", w.Code)
	}
	publish.Set("device", client.ID)
	if w = req("POST", "/applications", publish.Encode(), "", admin); w.Code != 303 {
		t.Fatal("publish", w.Code, w.Body.String())
	}
	leases := func() []meshLease {
		b, _ := json.Marshal(p)
		w := req("POST", path, string(b), token, nil)
		if w.Code != 200 {
			t.Fatal("mesh poll", w.Code, w.Body.String())
		}
		var r struct {
			Leases  []meshLease `json:"mesh_leases"`
			Seconds int         `json:"mesh_lease_seconds"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil || r.Seconds != 20 {
			t.Fatal(err, r.Seconds)
		}
		return r.Leases
	}
	got := leases()
	if len(got) != 1 || got[0].IP != hostIP || got[0].Port != 15432 || got[0].Target != 5432 || len(got[0].Allow) != 1 || got[0].Allow[0] != clientIP {
		t.Fatal("wrong mesh lease", got)
	}
	dns := func(node core.JoinResponse) []core.ApplicationDNSRecord {
		w := req("GET", "/api/v1/nodes/"+node.ID+"/config", "", node.Token, nil)
		if w.Code != 200 {
			t.Fatal("node config", w.Code, w.Body.String())
		}
		var cfg core.Config
		if err := json.Unmarshal(w.Body.Bytes(), &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg.ApplicationDNS
	}
	if len(dns(host)) != 0 {
		t.Fatal("DNS published before listener acknowledgement")
	}
	p.MeshReady = []string{got[0].ID}
	leases()
	if gotDNS := dns(host); len(gotDNS) != 1 || gotDNS[0].Name != "db.tb-apps.apps.home.arpa" || gotDNS[0].IP != hostIP {
		t.Fatal("DNS", gotDNS)
	}
	if len(dns(client)) != 0 || len(dns(otherClient)) != 0 {
		t.Fatal("DNS leaked outside selected gateway")
	}
	w = req("GET", "/applications?connector="+id, "", "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Private listener ready") {
		t.Fatal("mesh dashboard", w.Code, w.Body.String())
	}
	if err := st.Revoke(client.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if len(leases()) != 0 || len(dns(host)) != 0 {
		t.Fatal("revoked device retained lease or DNS")
	}
	publish.Set("action", "unpublish")
	if w = req("POST", "/applications", publish.Encode(), "", admin); w.Code != 303 {
		t.Fatal("unpublish", w.Code, w.Body.String())
	}
	f = url.Values{"csrf": {csrf}, "connector": {id}, "name": {"db"}, "uid": {"bad"}, "action": {"scale"}, "replicas": {"0"}}
	if w = req("POST", "/applications", f.Encode(), "", admin); w.Code != 409 {
		t.Fatal("stale generation", w.Code)
	}
	f.Set("uid", "deployment-uid")
	if w = req("POST", "/applications", f.Encode(), "", admin); w.Code != 303 {
		t.Fatal("scale", w.Code)
	}
	j := poll(p, token, 200)
	if j == nil || j.Action != "scale" || j.Replicas != 0 {
		t.Fatal("scale operation")
	}
	w = req("POST", "/applications", url.Values{"csrf": {csrf}, "connector": {id}, "action": {"revoke"}}.Encode(), "", admin)
	if w.Code != 303 {
		t.Fatal("revoke", w.Code)
	}
	poll(p, token, 403)
	w = req("POST", "/applications", url.Values{"csrf": {csrf}, "action": {"register"}, "name": {"private-ai-test"}, "intent": {"private-ai"}}.Encode(), "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "--gpu-inventory connect") ||
		!strings.Contains(w.Body.String(), "Check connection and continue") ||
		w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("AI registration page", w.Code)
	}
	newCreds := regexp.MustCompile(`readonly value="([A-Za-z0-9_-]{43})"`).FindAllStringSubmatch(w.Body.String(), -1)
	if len(newCreds) != 1 {
		t.Fatal("unexpected credentials in registration")
	}
	newID := newCreds[0][1]
	newToken, _ := core.Secret()
	dataPair, _ := json.Marshal(map[string]string{"hash": core.Hash(newToken)})
	pairPath := "/api/v1/cluster-connectors/" + newID + "/pair"
	w = req("POST", pairPath, string(dataPair), "", nil)
	if w.Code != 200 {
		t.Fatal("pair request", w.Code, w.Body.String())
	}
	var challenge map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &challenge); err != nil {
		t.Fatal(err)
	}
	approve := url.Values{"csrf": {csrf}, "challenge": {challenge["challenge"]}, "code": {core.Hash(newToken)[:8]}}
	if got := req("POST", "/cluster-pair", approve.Encode(), "", ordinary); got.Code != 403 {
		t.Fatal("ordinary pair", got.Code)
	}
	if got := req("POST", "/cluster-pair", approve.Encode(), "", admin); got.Code != 200 {
		t.Fatal("admin pairing", got.Code, got.Body.String())
	}
	if got := req("POST", "/cluster-pair", approve.Encode(), "", admin); got.Code != 403 {
		t.Fatal("replayed pair", got.Code)
	}

	w = req("GET", "/applications?intent=private-ai&connector="+newID, "", "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Not ready for Private AI") ||
		strings.Contains(w.Body.String(), newToken) {
		t.Fatal("pending connection status", w.Code)
	}
	pending := appPoll{Cluster: "new-ai", Namespace: "tb-ai", Healthy: true, Diagnostic: appDiagnostic{Context: "new-ai", Endpoint: "https://127.0.0.1:6449"}}
	data, _ := json.Marshal(pending)
	w = req("POST", "/api/v1/cluster-connectors/"+newID+"/poll", string(data), newToken, nil)
	if w.Code != 200 {
		t.Fatal("AI connector poll", w.Code, w.Body.String())
	}
	w = req("GET", "/applications?intent=private-ai&connector="+newID, "", "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "/quickstart-ai?connector="+newID) {
		t.Fatal("new connection did not resume AI", w.Code)
	}
}
