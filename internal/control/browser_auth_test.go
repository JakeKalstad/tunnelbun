package control

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"tunnelbun/internal/identity"
	"tunnelbun/internal/testfixture"
)

func TestBrowserSessionRecovery(t *testing.T) {
	dir := t.TempDir()
	st, err := testfixture.OpenNetworks(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	const password = "a-long-test-password"
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte(password), 0600); err != nil {
		t.Fatal(err)
	}
	ids := testIdentity(t, filepath.Join(dir, "id"), pw)
	if err := ids.AddUser("admin", "alice", "Alice", "", password); err != nil {
		t.Fatal(err)
	}
	h, err := newServer(context.Background(), st, Settings{IdentityStore: ids, BaseURL: "https://tunnelbun.local:8443", PrivateCA: []byte("test-ca")})
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path string, form url.Values, cookie *http.Cookie, accept string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://tunnelbun.local:8443"+path, strings.NewReader(form.Encode()))
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if accept != "" {
			r.Header.Set("Accept", accept)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	field := func(w *httptest.ResponseRecorder, name string) string {
		match := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `" value="([^"]*)"`).FindStringSubmatch(w.Body.String())
		if len(match) != 2 {
			t.Fatalf("missing %s in response %d", name, w.Code)
		}
		// html/template escapes query separators.
		return strings.ReplaceAll(match[1], "&amp;", "&")
	}
	login := func(user, page, next string) (*http.Cookie, string) {
		t.Helper()
		w := call("GET", page, nil, nil, "")
		form := url.Values{"username": {user}, "password": {password}, "csrf": {field(w, "csrf")}, "return_to": {next}}
		w = call("POST", "/login", form, w.Result().Cookies()[0], "")
		if w.Code != 303 {
			t.Fatal("login failed", w.Code)
		}
		for _, c := range w.Result().Cookies() {
			if c.Name == "tunnelbun_session" && c.Value != "" {
				return c, w.Header().Get("Location")
			}
		}
		t.Fatal("missing session")
		return nil, ""
	}
	stale := &http.Cookie{Name: "tunnelbun_session", Value: strings.Repeat("x", 43)}
	adminPages := []string{"/networks", "/networks/home", "/networks/home/setup", "/devices", "/audit", "/dns", "/identity", "/access-policy", "/applications", "/clusters", "/gpu-setup", "/quickstart-ai", "/agents", "/privacy", "/relay", "/capabilities", "/operations"}
	for _, cookie := range []*http.Cookie{nil, stale} {
		for _, path := range append(append([]string{}, adminPages...), "/start", "/networks/home/discovery", "/account/security", "/my-devices", "/connect?network=home&platform=agent", "/onboarding?network=home", "/rtc?network=home", "/automation") {
			w := call("GET", path, nil, cookie, "")
			loc := w.Header().Get("Location")
			if w.Code != 303 || loc != identity.BrowserLoginURL(path, false) {
				t.Errorf("GET %s: %d %s", path, w.Code, loc)
			}
		}
		for _, path := range []string{"/applications", "/agents", "/start", "/networks/create", "/networks/home/endpoint", "/identity/user-create", "/onboarding/invite", "/access-policy", "/remote-access", "/quickstart-ai/watch", "/connect", "/gateway", "/dns", "/nodes/device/revoke", "/rtc", "/rtc-devices/send", "/automation", "/activate", "/account/security", "/logout", "/invites"} {
			w := call("POST", path, url.Values{"csrf": {"old"}, "secret": {"never-forward"}}, cookie, "")
			loc := w.Header().Get("Location")
			if w.Code != 303 || !strings.HasPrefix(loc, "/login?") || !strings.Contains(loc, "retry=1") || strings.Contains(loc, "never-forward") {
				t.Errorf("POST %s: %d %s", path, w.Code, loc)
			}
		}
	}
	// Browser navigation to a protected attachment is recovered; command-line
	// download clients and bearer endpoints are not redirected to HTML.
	for _, path := range []string{"/downloads/ca.crt", "/audit/export"} {
		w := call("GET", path, nil, stale, "text/html")
		if w.Code != 303 || !strings.HasPrefix(w.Header().Get("Location"), "/login") {
			t.Errorf("browser download %s: %d", path, w.Code)
		}
		w = call("GET", path, nil, stale, "application/json")
		if w.Code != 403 || w.Header().Get("Location") != "" {
			t.Errorf("machine download %s: %d", path, w.Code)
		}
	}
	w := call("POST", "/rtc-devices/check-in", url.Values{"heartbeat": {"1"}}, stale, "application/json")
	if w.Code != 401 || w.Header().Get("Location") != "" {
		t.Fatal("heartbeat redirected", w.Code)
	}
	w = call("POST", "/api/v1/cluster-connectors/anything/poll", nil, stale, "")
	if w.Code != 403 || w.Header().Get("Location") != "" {
		t.Fatal("connector API redirected", w.Code)
	}

	// The login page retains the validated destination but never retains a POST.
	w = call("GET", "/applications?connector=abc&intent=private-ai&token=secret", nil, stale, "")
	target := "/applications?connector=abc&intent=private-ai"
	loc := w.Header().Get("Location")
	w = call("GET", loc, nil, nil, "")
	if field(w, "return_to") != target || strings.Contains(w.Body.String(), "token=secret") {
		t.Fatal("unsafe continuation")
	}
	admin, dest := login("admin", loc, target)
	if dest != target {
		t.Fatal("lost destination", dest)
	}
	w = call("POST", "/applications", url.Values{"csrf": {"stale"}}, admin, "")
	if w.Code != 403 || w.Header().Get("Location") != "" || !strings.Contains(w.Body.String(), "Form no longer valid") {
		t.Fatal("stale CSRF not distinguished", w.Code)
	}
	alice, dest := login("alice", "/login", "//evil.invalid")
	if dest != "/" {
		t.Fatal("open redirect", dest)
	}
	for _, path := range adminPages {
		w = call("GET", path, nil, alice, "")
		if w.Code != 403 || w.Header().Get("Location") != "" || !strings.Contains(w.Body.String(), "Access not permitted") || !strings.Contains(w.Body.String(), "/my-devices") {
			t.Errorf("GET %s: denied user misrouted: %d", path, w.Code)
		}
	}
	w = call("POST", "/networks/create", url.Values{"csrf": {"bad"}}, alice, "")
	if w.Code != 403 || w.Header().Get("Location") != "" || !strings.Contains(w.Body.String(), "Access not permitted") {
		t.Fatal("ordinary user was not properly denied", w.Code)
	}
}
