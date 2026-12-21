package control

import (
	"context"
	"encoding/base64"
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

func TestRemoteAccessAndOps(t *testing.T) {
	dir := t.TempDir()
	st, err := testfixture.OpenNetworks(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	const password = "a-long-test-password"
	pw := filepath.Join(dir, "pw")
	if err = os.WriteFile(pw, []byte(password), 0600); err != nil {
		t.Fatal(err)
	}
	ids := testIdentity(t, filepath.Join(dir, "id"), pw)
	if err = ids.AddGroup("admin", "tunnelbun-home", ""); err != nil {
		t.Fatal(err)
	}
	if err = ids.AddUser("admin", "alice", "Alice", "", password); err != nil {
		t.Fatal(err)
	}
	if err = ids.EditUser("admin", "alice", "Alice", "", "", []string{"tunnelbun-home"}, false); err != nil {
		t.Fatal(err)
	}
	h, err := newServer(context.Background(), st, Settings{BaseURL: "https://tunnelbun.local:8443", IdentityStore: ids})
	if err != nil {
		t.Fatal(err)
	}

	enroll := func(net, owner, name, endpoint string, index byte) core.JoinResponse {
		t.Helper()
		raw := make([]byte, 32)
		raw[0] = index
		n, e := st.EnrollAuthorized(net, owner, core.JoinRequest{Name: name, PublicKey: base64.StdEncoding.EncodeToString(raw), Endpoint: endpoint}, false)
		if e != nil {
			t.Fatal(e)
		}
		return n
	}
	gw := enroll("home", "admin", "gateway", "192.0.2.1:51820", 1)
	if err = st.SetGateway("home", gw.ID, "", "admin", false); err != nil {
		t.Fatal(err)
	}
	report := func() {
		t.Helper()
		cfg, e := st.Config(gw.ID, gw.Token)
		if e != nil {
			t.Fatal(e)
		}
		e = st.ReportHealth(gw.ID, gw.Token, core.Health{Revision: cfg.GatewayRevision, AccessPolicyVersion: 1, Tunnel: true, Firewall: true, Forward4: true, Forward6: true})
		if e != nil {
			t.Fatal(e)
		}
	}
	report()
	if err = st.SetAccessPolicy("home", "admin", core.AccessPolicy{Restricted: true}); err != nil {
		t.Fatal(err)
	}
	src := enroll("home", "alice", "alice-laptop", "", 2)
	dst := enroll("home", "admin", "remote-server", "", 3)
	private := enroll("home", "admin", "admin-private", "", 4)
	other := enroll("p2p", "admin", "other-network-server", "", 5)
	call := func(method, path string, cookie *http.Cookie, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://tunnelbun.local:8443"+path, strings.NewReader(form.Encode()))
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	csrf := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
		if len(m) != 2 {
			t.Fatal("missing csrf", w.Code, w.Body.String())
		}
		return m[1]
	}
	login := func(user string) *http.Cookie {
		t.Helper()
		w := call("GET", "/login", nil, nil)
		w = call("POST", "/login", w.Result().Cookies()[0], url.Values{"username": {user}, "password": {password}, "csrf": {csrf(w)}})
		if w.Code != 303 {
			t.Fatal("login failed", w.Code)
		}
		for _, c := range w.Result().Cookies() {
			if c.Name == "tunnelbun_session" && c.Value != "" {
				return c
			}
		}
		t.Fatal("missing session")
		return nil
	}
	admin, alice := login("admin"), login("alice")
	page := "/remote-access?network=home"
	get := func(c *http.Cookie) *httptest.ResponseRecorder { return call("GET", page, c, nil) }
	token := csrf(get(admin))
	form := func(action, source, dest, port, csrf string) url.Values {
		return url.Values{"action": {action}, "network": {"home"}, "source": {source}, "destination": {dest}, "port": {port}, "csrf": {csrf}}
	}
	post := func(c *http.Cookie, f url.Values) *httptest.ResponseRecorder {
		return call("POST", "/remote-access", c, f)
	}
	if w := call("GET", page, nil, nil); w.Code != 303 || !strings.Contains(w.Header().Get("Location"), "remote-access") {
		t.Fatal("login recovery", w.Code, w.Header())
	}
	if w := post(admin, form("grant", src.ID, dst.ID, "22", "wrong")); w.Code != 403 {
		t.Fatal("csrf", w.Code)
	}
	if w := post(alice, form("grant", src.ID, dst.ID, "22", csrf(get(alice)))); w.Code != 403 {
		t.Fatal("user mutation", w.Code)
	}
	for _, f := range []url.Values{form("grant", src.ID, other.ID, "22", token), form("grant", gw.ID, dst.ID, "22", token), form("grant", src.ID, src.ID, "22", token), form("grant", src.ID, dst.ID, "--", token), form("bad", src.ID, dst.ID, "22", token)} {
		if w := post(admin, f); w.Code != 400 {
			t.Fatal("invalid accepted", w.Code, w.Body.String())
		}
	}
	if w := post(admin, form("grant", src.ID, dst.ID, "22", token)); w.Code != 303 {
		t.Fatal("grant", w.Code, w.Body.String())
	}
	if w := post(admin, form("grant", src.ID, dst.ID, "22", token)); w.Code != 400 {
		t.Fatal("duplicate grant", w.Code)
	}
	// Custom grants made from the separate policy workspace have the
	// same exact audit and can be removed via Remote access.
	custom := form("add", src.ID, dst.ID, "8443", token)
	custom.Set("protocol", "tcp")
	if w := call("POST", "/access-policy", admin, custom); w.Code != 303 {
		t.Fatal("custom add", w.Code)
	}
	if w := post(admin, form("remove", src.ID, dst.ID, "8443", token)); w.Code != 303 {
		t.Fatal("custom remote remove", w.Code)
	}
	if w := post(admin, form("grant", private.ID, dst.ID, "3389", token)); w.Code != 303 {
		t.Fatal("second grant", w.Code)
	}
	if w := get(alice); w.Code != 200 || !strings.Contains(w.Body.String(), "remote-server") || strings.Contains(w.Body.String(), "admin-private") || strings.Contains(w.Body.String(), "StrictHostKeyChecking") || !strings.Contains(w.Body.String(), "Waiting for gateway verification") {
		t.Fatal("pending or private scope", w.Code, w.Body.String())
	}
	time.Sleep(1100 * time.Millisecond)
	report()
	if w := get(alice); w.Code != 200 || !strings.Contains(w.Body.String(), "Current policy reported by gateway") || !strings.Contains(w.Body.String(), "ssh -o StrictHostKeyChecking=yes") || strings.Contains(w.Body.String(), "admin-private") || strings.Contains(w.Body.String(), gw.Token) || strings.Contains(w.Body.String(), "Grant access</button>") {
		t.Fatal("applied user view", w.Code, w.Body.String())
	}
	if w := call("GET", "/remote-access?network=p2p", admin, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "other-network-server") || !strings.Contains(w.Body.String(), "connection hints") {
		t.Fatal("standard network hints", w.Code)
	}
	if w := call("GET", "/remote-access?network=p2p", alice, nil); w.Code != 404 {
		t.Fatal("cross-network inventory", w.Code)
	}
	standard := form("grant", src.ID, other.ID, "22", token)
	standard.Set("network", "p2p")
	if w := post(admin, standard); w.Code != 409 {
		t.Fatal("grant in standard network", w.Code)
	}
	if w := post(admin, form("remove", src.ID, dst.ID, "22", token)); w.Code != 303 {
		t.Fatal("remove grant", w.Code)
	}
	if w := get(alice); w.Code != 200 || strings.Contains(w.Body.String(), "remote-server") {
		t.Fatal("removed grant visible", w.Code)
	}
	// The actual generated gateway configuration, not only the visible UI.
	cfg, err := st.Config(gw.ID, gw.Token)
	if err != nil || len(cfg.AccessRules) != 1 || cfg.AccessRules[0].Port != 3389 {
		t.Fatal("wrong config", cfg.AccessRules, err)
	}
	audit := st.Snapshot().Audit
	gotGrant, gotRemove := false, false
	wantTarget := "home/" + src.ID + "/" + dst.ID + "/tcp/22"
	for _, a := range audit {
		if a.Target == wantTarget && a.Actor == "admin" {
			gotGrant = gotGrant || a.Action == "access.grant"
			gotRemove = gotRemove || a.Action == "access.remove"
		}
	}
	if !gotGrant || !gotRemove {
		t.Fatal("missing exact audit", audit)
	}
	if w := post(admin, form("grant", src.ID, dst.ID, "22", token)); w.Code != 303 {
		t.Fatal("regrant", w.Code)
	}
	if err := st.Revoke(dst.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if w := get(alice); w.Code != 200 || strings.Contains(w.Body.String(), "remote-server") {
		t.Fatal("revoked destination visible", w.Code)
	}
	for _, book := range opsRunbooks {
		w := call("GET", "/operations?runbook="+book.ID, admin, nil)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Acceptance check") || !strings.Contains(w.Body.String(), "If it fails") {
			t.Fatal("runbook", book.ID, w.Code)
		}
	}
	if w := call("GET", "/operations?runbook=unknown", admin, nil); w.Code != 404 {
		t.Fatal("unknown runbook", w.Code)
	}
	if w := call("GET", "/operations", admin, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "Not monitored by controller") {
		t.Fatal("ops status", w.Code)
	}
	if w := call("GET", "/operations", alice, nil); w.Code != 403 {
		t.Fatal("nonadmin ops", w.Code)
	}
}
