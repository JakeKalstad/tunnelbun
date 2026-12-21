package control

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"tunnelbun/internal/core"
	"tunnelbun/internal/testfixture"
)

func TestUXNavigationAndOwnership(t *testing.T) {
	dir := t.TempDir()
	st, e := testfixture.OpenNetworks(filepath.Join(dir, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	pw := filepath.Join(dir, "pw")
	if e = os.WriteFile(pw, []byte("a-long-test-password"), 0600); e != nil {
		t.Fatal(e)
	}
	h, e := newServer(context.Background(), st, Settings{BaseURL: "http://127.0.0.1:8080", IdentityStore: testIdentity(t, filepath.Join(dir, "identity.json"), pw)})
	if e != nil {
		t.Fatal(e)
	}
	call := func(method, path string, form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		if method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	csrfOf := func(w *httptest.ResponseRecorder) string {
		m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
		if len(m) != 2 {
			t.Fatal("missing csrf", w.Code)
		}
		return m[1]
	}
	login := func(user string) (*http.Cookie, string) {
		w := call("GET", "/login", nil, nil)
		v := url.Values{"username": {user}, "password": {"a-long-test-password"}, "csrf": {csrfOf(w)}}
		w = call("POST", "/login", v, w.Result().Cookies()[0])
		if w.Code != 303 {
			t.Fatal(w.Code, w.Body.String())
		}
		for _, c := range w.Result().Cookies() {
			if c.Name == "tunnelbun_session" && c.Value != "" {
				return c, csrfOf(call("GET", "/connect", nil, c))
			}
		}
		t.Fatal("no session")
		return nil, ""
	}
	for _, path := range []string{"/", "/login"} {
		w := call("GET", path, nil, nil)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Tunnelbun") || !strings.Contains(w.Body.String(), "/brand/favicon.svg") {
			t.Fatalf("missing brand on %s: %d", path, w.Code)
		}
	}
	for _, name := range []string{"bun-icon.svg", "bun-hello.svg", "bun-agent.svg", "favicon.svg"} {
		w := call("GET", "/brand/"+name, nil, nil)
		if w.Code != 200 || w.Header().Get("Content-Type") != "image/svg+xml" || w.Header().Get("ETag") == "" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
			t.Fatalf("invalid brand response for %s: %d", name, w.Code)
		}
	}
	for _, name := range []string{"layout.html", "rtc-client.js", "unknown.svg"} {
		if w := call("GET", "/brand/"+name, nil, nil); w.Code != 404 {
			t.Fatalf("unexpected public asset: %s", name)
		}
	}
	admin, csrf := login("admin")
	for _, path := range []string{"/capabilities", "/capabilities?network=home&capability=dns&step=apply", "/capabilities?network=home&capability=clusters&step=verify", "/relay?step=apply"} {
		w := call("GET", path, nil, admin)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `aria-current="step"`) {
			t.Fatalf("wizard %s: %d %s", path, w.Code, w.Body.String())
		}
	}
	wcap := call("GET", "/capabilities?capability=dns", nil, admin)
	if !strings.Contains(wcap.Body.String(), "Not enabled") || strings.Contains(wcap.Body.String(), "make dns-repair") {
		t.Fatal("disabled DNS should default to configure")
	}
	if w := call("GET", "/capabilities", nil, nil); w.Code != 303 {
		t.Fatal("anonymous access", w.Code)
	}

	post := func(path string, f url.Values) *httptest.ResponseRecorder {
		f.Set("csrf", csrf)
		return call("POST", path, f, admin)
	}
	if w := post("/identity/group-create", url.Values{"name": {"tunnelbun-home"}}); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := post("/identity/user-create", url.Values{"username": {"alice"}, "password": {"a-long-test-password"}}); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := post("/identity/user-update", url.Values{"username": {"alice"}, "groups": {"tunnelbun-home"}}); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	alice, acsrf := login("alice")
	for _, path := range []string{"/access-policy", "/audit/export"} {
		if w := call("GET", path, nil, alice); w.Code != 403 {
			t.Fatal("non-admin access", path, w.Code)
		}
	}
	if w := call("GET", "/capabilities", nil, alice); w.Code != 403 {
		t.Fatal("non-admin access", w.Code)
	}
	add := func(owner, net, name string, k byte) core.JoinResponse {
		token, e := st.NewInvite(net, owner)
		if e != nil {
			t.Fatal(e)
		}
		b := make([]byte, 32)
		b[0] = k
		j, e := st.Join(token, core.JoinRequest{Name: name, PublicKey: base64.StdEncoding.EncodeToString(b)})
		if e != nil {
			t.Fatal(e)
		}
		return j
	}
	own := add("alice", "home", "alice-phone", 1)
	other := add("admin", "p2p", "private-admin-machine", 2)
	for i := 0; i < 27; i++ {
		add("admin", "home", fmt.Sprintf("node-%02d", i), byte(i+3))
	}
	for _, path := range []string{"/", "/networks", "/networks/home", "/networks/home/discovery", "/devices", "/devices?page=2", "/audit", "/access-policy", "/identity", "/identity?tab=groups", "/identity?tab=clients", "/identity?tab=ldap", "/identity?tab=audit", "/connect", "/activate", "/my-devices", "/docs", "/clusters", "/clusters?host=" + other.ID, "/relay"} {
		w := call("GET", path, nil, admin)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Documentation") || strings.Contains(w.Body.String(), "<script") {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
	}
	// Each wizard is routed on the server, not a client-side hide/show checklist.
	for _, tc := range []struct{ path, want, absent string }{
		{"/?network=home&step=access", "Give someone access", `<ol class="steps">`},
		{"/?network=home&step=gateway", "Open gateway wizard", "Give someone access"},
		{"/networks/home/setup?step=host", `data-step="host"`, `name="subnet"`},
		{"/networks/home/setup?step=routing", `data-step="routing"`, `name="endpoint"`},
		{"/networks/home/setup?step=verify", "Verify gateway readiness", "Gateway installation commands"},
		{"/networks/home/setup?step=devices", "Connect and verify clients", "Gateway configuration commands"},
		{"/clusters?host=" + other.ID + "&step=preflight", `data-step="preflight"`, `name="pods"`},
		{"/clusters?host=" + other.ID + "&step=configure", `name="pods"`, "Discovered clusters"},
		{"/clusters?host=" + other.ID + "&step=inventory", "Discovered clusters", `name="pods"`},
		{"/connect?platform=cast", "No VPN installation required", "Download configuration"},
	} {
		w := call("GET", tc.path, nil, admin)
		body := w.Body.String()
		if w.Code != 200 || !strings.Contains(body, tc.want) || strings.Contains(body, tc.absent) || strings.Contains(body, "<script") {
			t.Fatalf("wizard %s: expected %q absent %q: %d %s", tc.path, tc.want, tc.absent, w.Code, body)
		}
	}
	for _, topic := range topics {
		w := call("GET", "/docs/"+topic.ID, nil, nil)
		if w.Code != 200 || !strings.Contains(w.Body.String(), topic.Title) {
			t.Fatal(topic.ID, w.Code)
		}
	}
	for _, path := range []string{"/networks", "/networks/home", "/networks/home/setup", "/devices", "/audit", "/access-policy", "/identity", "/clusters", "/relay"} {
		if w := call("GET", path, nil, alice); w.Code != 403 {
			t.Fatal(path, w.Code)
		}
	}
	if w := call("GET", "/networks/home/discovery", nil, alice); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := call("GET", "/networks/p2p/discovery", nil, alice); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := call("GET", "/api/v1/nodes/"+own.ID+"/discovery", nil, alice); w.Code != 401 {
		t.Fatal(w.Code)
	}
	w := call("GET", "/my-devices", nil, alice)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "alice-phone") || strings.Contains(w.Body.String(), "private-admin-machine") || strings.Contains(w.Body.String(), "node-01") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = call("POST", "/nodes/"+other.ID+"/revoke", url.Values{"csrf": {acsrf}}, alice); w.Code != 404 {
		t.Fatal(w.Code)
	}
	if w = call("POST", "/nodes/"+own.ID+"/revoke", url.Values{"csrf": {"bad"}}, alice); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w = call("POST", "/nodes/"+own.ID+"/revoke", url.Values{"csrf": {acsrf}}, alice); w.Code != 303 {
		t.Fatal(w.Code)
	}
	if !st.Snapshot().Nodes[own.ID].Revoked || st.Snapshot().Nodes[other.ID].Revoked {
		t.Fatal("ownership violation")
	}
	w = call("GET", "/devices?q=node-&page=2", nil, admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Page 2 of 2") || strings.Contains(w.Body.String(), "node-00") {
		t.Fatal(w.Code, w.Body.String())
	}
	w = call("GET", "/docs?q=LDAP", nil, nil)
	if !strings.Contains(w.Body.String(), "Identity, OIDC and LDAP") || strings.Contains(w.Body.String(), "Quick start") {
		t.Fatal(w.Body.String())
	}
	w = call("GET", "/style.css", nil, nil)
	if w.Code != 200 || w.Header().Get("ETag") == "" {
		t.Fatal("CSS not cacheable")
	}
	r := httptest.NewRequest("GET", "/style.css", nil)
	r.Header.Set("If-None-Match", w.Header().Get("ETag"))
	out := httptest.NewRecorder()
	h.ServeHTTP(out, r)
	if out.Code != 304 {
		t.Fatal(out.Code)
	}

}

func TestFreshGuidedSetup(t *testing.T) {
	dir := t.TempDir()
	st, e := core.Open(filepath.Join(dir, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	pw := filepath.Join(dir, "pw")
	if e = os.WriteFile(pw, []byte("a-long-test-password"), 0600); e != nil {
		t.Fatal(e)
	}
	h, e := newServer(context.Background(), st, Settings{BaseURL: "http://127.0.0.1:8080", IdentityStore: testIdentity(t, filepath.Join(dir, "identity.json"), pw)})
	if e != nil {
		t.Fatal(e)
	}
	call := func(method, path string, form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		if method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	csrfOf := func(w *httptest.ResponseRecorder) string {
		m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
		if len(m) != 2 {
			t.Fatal("missing csrf", w.Code)
		}
		return m[1]
	}
	login := func(user string) (*http.Cookie, string) {
		w := call("GET", "/login", nil, nil)
		v := url.Values{"username": {user}, "password": {"a-long-test-password"}, "csrf": {csrfOf(w)}}
		w = call("POST", "/login", v, w.Result().Cookies()[0])
		if w.Code != 303 {
			t.Fatal(w.Code, w.Body.String())
		}
		for _, c := range w.Result().Cookies() {
			if c.Name == "tunnelbun_session" && c.Value != "" {
				return c, csrfOf(call("GET", "/connect", nil, c))
			}
		}
		t.Fatal("no session")
		return nil, ""
	}

	admin, csrf := login("admin")
	w := call("GET", "/", nil, admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "No networks yet") || !strings.Contains(w.Body.String(), "Welcome to Tunnelbun") || !strings.Contains(w.Body.String(), "Install an application") {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, goal := range []string{"home", "cluster", "peer", "agent", "host", "dns", "local-dns"} {
		w := call("GET", "/start?goal="+goal, nil, admin)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Create network") {
			t.Fatalf("%s: %d %s", goal, w.Code, w.Body.String())
		}
	}
	w = call("GET", "/start?goal=private-ai", nil, admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Open Private AI") || strings.Contains(w.Body.String(), "Create network &amp; continue") {
		t.Fatalf("Private AI incorrectly requires a network: %d %s", w.Code, w.Body.String())
	}
	w = call("GET", "/start?goal=cluster", nil, admin)
	for _, want := range []string{"Create a local cluster", "Create a GPU cluster", "Connect an existing cluster"} {
		if w.Code != 200 || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("missing cluster path %q", want)
		}
	}
	if len(st.Snapshot().Networks) != 0 {
		t.Fatal("GET created a network")
	}
	for _, goal := range []string{"home", "cluster", "peer", "agent"} {
		name := "My " + goal
		form := url.Values{"csrf": {csrf}, "goal": {goal}, "name": {name}}
		w := call("POST", "/start", form, admin)
		if w.Code != 303 || w.Header().Get("Location") != "/start?goal="+goal+"&network=my-"+goal {
			t.Fatal(w.Code, w.Header(), w.Body.String())
		}
		w = call("GET", w.Header().Get("Location"), nil, admin)
		if w.Code != 200 || !strings.Contains(w.Body.String(), name) {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if len(st.Snapshot().Networks) != 4 {
		t.Fatal("expected four named networks")
	}
	w = call("POST", "/start", url.Values{"csrf": {"wrong"}, "goal": {"home"}, "name": {"Fail"}}, admin)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	w = call("POST", "/start", url.Values{"csrf": {csrf}, "goal": {"home"}, "name": {"My home"}}, admin)
	if w.Code != 409 {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, path := range []string{"/start?goal=local-dns&network=my-home", "/rtc?network=my-peer", "/clusters?network=my-cluster", "/connect?platform=agent&network=my-agent&step=runtime", "/connect?platform=agent&network=my-agent&step=run", "/privacy", "/quickstart-ai", "/quickstart-ai?network=my-agent", "/quickstart-ai?network=my-cluster&target=cluster"} {
		w := call("GET", path, nil, admin)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		if strings.HasPrefix(path, "/quickstart-ai") && (!strings.Contains(w.Body.String(), "Set up my computer") || !strings.Contains(w.Body.String(), "Use an existing cluster") || strings.Contains(w.Body.String(), "Advanced Private AI deployment")) {
			t.Fatal("fresh AI setup did not guide onboarding", path)
		}
	}
}
