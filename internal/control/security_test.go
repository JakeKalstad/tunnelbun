package control

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"tunnelbun/internal/testfixture"

	"tunnelbun/internal/identity"
)

func TestAccountSecurityUsesWorkspace(t *testing.T) {
	dir := t.TempDir()
	st, err := testfixture.OpenNetworks(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	pw := filepath.Join(dir, "pw")
	const password = "a-long-test-password"
	if err := os.WriteFile(pw, []byte(password), 0600); err != nil {
		t.Fatal(err)
	}
	ids := testIdentity(t, filepath.Join(dir, "identity"), pw)
	if err := ids.AddUser("admin", "alice", "Alice", "", password); err != nil {
		t.Fatal(err)
	}
	p, err := identity.New(ids, "http://127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{store: st, idp: p, devices: deviceFlow{requests: map[string]*deviceRequest{}}}
	h := s.routes()
	call := func(method, path string, cookie *http.Cookie, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		if cookie != nil {
			r.AddCookie(cookie)
		}
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := call("GET", "/account/security", nil, nil); w.Code != 303 || w.Header().Get("Location") != identity.BrowserLoginURL("/account/security", false) {
		t.Fatal("anonymous security page", w.Code)
	}
	for _, name := range []string{"admin", "alice"} {
		t.Run(name, func(t *testing.T) {
			u, _ := ids.User(name)
			w := httptest.NewRecorder()
			if !p.StartSession(w, httptest.NewRequest("GET", "/", nil), u) {
				t.Fatal("session creation failed")
			}
			cookie := w.Result().Cookies()[0]
			w = call("GET", "/account/security", cookie, nil)
			body := w.Body.String()
			for _, expected := range []string{`class="sidebar"`, `class="mobile-menu"`, `href="/account/security" aria-current="page"`, `Two-factor authentication`, `Not enabled`, `value="begin"`, `action="/logout"`} {
				if w.Code != 200 || !strings.Contains(body, expected) {
					t.Fatalf("missing %s: %d", expected, w.Code)
				}
			}
			if strings.Contains(body, `href="/identity"`) != (name == "admin") {
				t.Fatal("incorrect role navigation")
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("security page cacheable")
			}
			csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(body)
			if len(csrf) != 2 {
				t.Fatal("missing CSRF")
			}
			form := url.Values{"csrf": {csrf[1]}, "action": {"begin"}, "password": {"wrong"}}
			w = call("POST", "/account/security", cookie, form)
			if w.Code != 403 || !strings.Contains(w.Body.String(), "Invalid credentials") || !strings.Contains(w.Body.String(), `class="sidebar"`) {
				t.Fatal("incorrect password feedback", w.Code)
			}
			form.Set("password", password)
			w = call("POST", "/account/security", cookie, form)
			body = w.Body.String()
			if w.Code != 200 || !strings.Contains(body, `class="sidebar"`) || !strings.Contains(body, `Setup in progress`) || !strings.Contains(body, `value="enable"`) || !regexp.MustCompile(`<code>[A-Z2-7]{32}</code>`).MatchString(body) {
				t.Fatal("enrolment view missing", w.Code)
			}
		})
	}
}
