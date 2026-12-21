package control

import (
	"context"
	"encoding/base64"
	"encoding/json"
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
	"tunnelbun/internal/identity"
	"tunnelbun/internal/testfixture"
	"tunnelbun/pkg/tunnelbunclient"
)

func TestRoutes(t *testing.T) {
	st, e := testfixture.OpenNetworks(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	passwordFile := filepath.Join(t.TempDir(), "password")
	if e := os.WriteFile(passwordFile, []byte("a-long-test-password"), 0600); e != nil {
		t.Fatal(e)
	}
	h, e := newServer(context.Background(), st, Settings{BaseURL: "http://127.0.0.1:8080", IdentityStore: testIdentity(t, filepath.Join(t.TempDir(), "identity.json"), passwordFile)})
	if e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Sign in") {
		t.Fatal(w.Code, w.Body.String())
	}
	r = httptest.NewRequest("GET", "/login", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	loginCookie := w.Result().Cookies()[0]
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(w.Body.String())[1]
	r = httptest.NewRequest("POST", "/login", strings.NewReader(url.Values{"username": {"admin"}, "password": {"a-long-test-password"}, "csrf": {csrf}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(loginCookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == "tunnelbun_session" && c.Value != "" {
			sessionCookie = c
		}
	}
	if sessionCookie == nil {
		t.Fatal("no session")
	}
	r = httptest.NewRequest("GET", "/identity", nil)
	r.AddCookie(sessionCookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "LDAP import") || !strings.Contains(w.Body.String(), "tunnelbun-admins") {
		t.Fatal(w.Code, w.Body.String())
	}
	csrf = regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(w.Body.String())[1]
	postNetwork := func(action string, form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/networks/"+action, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		out := httptest.NewRecorder()
		h.ServeHTTP(out, req)
		return out
	}
	form := url.Values{"id": {"office"}, "name": {"Office"}, "prefix": {"172.20.0.0/24"}, "csrf": {csrf}}
	if w = postNetwork("create", form, nil); w.Code != 303 || !strings.HasPrefix(w.Header().Get("Location"), "/login?") {
		t.Fatal(w.Code)
	}
	form.Set("csrf", "bad")
	if w = postNetwork("create", form, sessionCookie); w.Code != 403 {
		t.Fatal(w.Code)
	}
	form.Set("csrf", csrf)
	if w = postNetwork("create", form, sessionCookie); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = postNetwork("create", form, sessionCookie); w.Code != 409 {
		t.Fatal(w.Code, w.Body.String())
	}
	form.Set("name", "Office VPN")
	if w = postNetwork("update", form, sessionCookie); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(sessionCookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if !strings.Contains(w.Body.String(), "Office VPN") || !strings.Contains(w.Body.String(), "tunnelbun-office") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = postNetwork("delete", form, sessionCookie); w.Code != 400 {
		t.Fatal(w.Code)
	}
	form.Set("confirm", "office")
	if w = postNetwork("delete", form, sessionCookie); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}

	r = httptest.NewRequest("POST", "/invites", strings.NewReader("network=home&csrf=bad"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(sessionCookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	r = httptest.NewRequest("POST", "/invites", strings.NewReader(url.Values{"network": {"home"}, "csrf": {csrf}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(sessionCookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "One-time enrolment token") {
		t.Fatal(w.Code, w.Body.String())
	}
	token, e := st.NewInvite("home", "admin")
	if e != nil {
		t.Fatal(e)
	}
	k := make([]byte, 32)
	k[0] = 1
	body, _ := json.Marshal(core.JoinRequest{Name: "test", PublicKey: base64.StdEncoding.EncodeToString(k)})
	r = httptest.NewRequest("POST", "/api/v1/join", strings.NewReader(string(body)))
	r.Header.Set("Authorization", "Bearer "+token)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var j core.JoinResponse
	if json.Unmarshal(w.Body.Bytes(), &j) != nil || j.ID == "" || j.Token == "" {
		t.Fatal("missing credentials")
	}
	r = httptest.NewRequest("GET", "/api/v1/nodes/"+j.ID+"/config", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal(w.Code)
	}
	r = httptest.NewRequest("GET", "/api/v1/nodes/"+j.ID+"/config", nil)
	r.Header.Set("Authorization", "Bearer "+j.Token)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
}

func TestDeviceFlowAndExport(t *testing.T) {
	dir := t.TempDir()
	st, e := testfixture.OpenNetworks(filepath.Join(dir, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	if e = st.CreateNetwork(core.Network{ID: "office", Name: "Office", Prefix: "172.20.1.0/27"}, "admin"); e != nil {
		t.Fatal(e)
	}
	pw := filepath.Join(dir, "password")
	if e = os.WriteFile(pw, []byte("a-long-test-password"), 0600); e != nil {
		t.Fatal(e)
	}
	ids, e := identity.Open(filepath.Join(dir, "identity.json"), "admin", pw)
	if e != nil {
		t.Fatal(e)
	}
	p, e := identity.New(ids, "http://127.0.0.1:8080")
	if e != nil {
		t.Fatal(e)
	}
	s := &Server{store: st, idp: p, devices: deviceFlow{requests: map[string]*deviceRequest{}}}
	h := s.routes()
	call := func(method, path, body string, cookie *http.Cookie, form bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if form {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := call("GET", "/login", "", nil, false)
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(w.Body.String())[1]
	w = call("POST", "/login", url.Values{"username": {"admin"}, "password": {"a-long-test-password"}, "csrf": {csrf}}.Encode(), w.Result().Cookies()[0], true)
	var session *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == "tunnelbun_session" && c.Value != "" {
			session = c
		}
	}
	if session == nil {
		t.Fatal("no session")
	}
	w = call("GET", "/activate", "", session, false)
	csrf = regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(w.Body.String())[1]
	k := make([]byte, 32)
	k[0] = 2
	req, _ := json.Marshal(tunnelbunclient.Request{Name: "new-phone", PublicKey: base64.StdEncoding.EncodeToString(k), Network: "office"})
	w = call("POST", "/api/v1/device/start", string(req), nil, false)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var ch tunnelbunclient.Challenge
	if e = json.Unmarshal(w.Body.Bytes(), &ch); e != nil {
		t.Fatal(e)
	}
	poll, _ := json.Marshal(map[string]string{"device_code": ch.DeviceCode})
	w = call("POST", "/api/v1/device/poll", string(poll), nil, false)
	if w.Code != 429 {
		t.Fatal(w.Code)
	}
	s.devices.requests[core.Hash(ch.DeviceCode)].Next = time.Now().Add(-time.Second)
	w = call("POST", "/api/v1/device/poll", string(poll), nil, false)
	if w.Code != 202 {
		t.Fatal(w.Code)
	}
	f := url.Values{"csrf": {csrf}, "code": {ch.UserCode}}
	w = call("POST", "/activate", f.Encode(), session, true)
	if !strings.Contains(w.Body.String(), "new-phone") {
		t.Fatal(w.Body.String())
	}
	f.Set("decision", "allow")
	w = call("POST", "/activate", f.Encode(), session, true)
	if !strings.Contains(w.Body.String(), "Device approved") {
		t.Fatal(w.Body.String())
	}
	s.devices.requests[core.Hash(ch.DeviceCode)].Next = time.Now().Add(-time.Second)
	w = call("POST", "/api/v1/device/poll", string(poll), nil, false)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	w = call("POST", "/api/v1/device/poll", string(poll), nil, false)
	if w.Code != 404 {
		t.Fatal("replay accepted", w.Code)
	}
	invite, e := st.NewInvite("office", "admin")
	if e != nil {
		t.Fatal(e)
	}
	k[0] = 3
	g, e := st.Join(invite, core.JoinRequest{Name: "gateway", PublicKey: base64.StdEncoding.EncodeToString(k), Endpoint: "192.0.2.1:51820"})
	if e != nil {
		t.Fatal(e)
	}
	if e = st.SetGateway("office", g.ID, "192.168.50.0/24", "admin", true); e != nil {
		t.Fatal(e)
	}
	cfg, err := st.Config(g.ID, g.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.ReportHealth(g.ID, g.Token, core.Health{Revision: cfg.GatewayRevision, Tunnel: true, Firewall: true, Forward4: true, Forward6: true, DNS4: true, DNS6: true, ListenPort: 51820}); err != nil {
		t.Fatal(err)
	}
	w = call("GET", "/connect", "", session, false)
	if !strings.Contains(w.Body.String(), "Office") || !strings.Contains(w.Body.String(), "Download configuration") {
		t.Fatal(w.Body.String())
	}
	w = call("POST", "/connect", url.Values{"csrf": {csrf}, "network": {"office"}, "name": {"tablet"}, "format": {"conf"}}.Encode(), session, true)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "AllowedIPs = 172.20.1.0/27, fd") || !strings.Contains(w.Body.String(), "/64, 192.168.50.0/24") || !strings.Contains(w.Body.String(), "/128") || !strings.Contains(w.Body.String(), "DNS = 172.20.1.") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("secret may be cached")
	}
	if strings.Contains(w.Body.String(), "TokenHash") {
		t.Fatal("unexpected credential")
	}
	w = call("POST", "/connect", url.Values{"csrf": {csrf}, "network": {"office"}, "name": {"tablet"}, "format": {"conf"}}.Encode(), session, true)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "already enrolled") {
		t.Fatal(w.Code, w.Body.String())
	}

}

// File-backed identity storage is confined to explicit test fixtures; the HTTP
// controller itself has no implicit file-storage fallback.
func testIdentity(t *testing.T, path, password string) *identity.Store {
	t.Helper()
	ids, err := identity.Open(path, "admin", password)
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

func TestNewRequiresIdentityStore(t *testing.T) {
	if _, err := New(context.Background(), nil, Settings{BaseURL: "http://127.0.0.1:8080", CommitDomains: func(core.Data, core.Data, identity.State, identity.State) error { return nil }}); err == nil {
		t.Fatal("implicit identity storage accepted")
	}
}
