package identity

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestAccountSecurityEnrollmentAndRecoveryView(t *testing.T) {
	_, p := setup(t)
	m := http.NewServeMux()
	p.Register(m)
	// First authenticate using the existing password-only login flow.
	w := req(m, "GET", "/login", nil, nil, "")
	w = req(m, "POST", "/login", url.Values{
		"csrf":     {field(t, w.Body.String(), "csrf")},
		"username": {"admin"}, "password": {"a-long-test-password"},
	}, w.Result().Cookies()[0], "")
	var session *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == "tunnelbun_session" && c.Value != "" {
			session = c
		}
	}
	if session == nil {
		t.Fatal("missing session")
	}
	// The controller's renderer must only receive live, workspace-authorized requests.
	var views []SecurityView
	p.RenderAccountSecurity = func(w http.ResponseWriter, v SecurityView, status int) {
		views = append(views, v)
		w.WriteHeader(status)
	}
	w = req(m, "GET", "/account/security", nil, session, "")
	if w.Code != 200 || len(views) != 1 || !views[0].Workspace || views[0].Enabled || views[0].CanManagePolicy {
		t.Fatal("unexpected initial view")
	}
	form := url.Values{"csrf": {views[0].CSRF}, "password": {"a-long-test-password"}, "action": {"begin"}}
	w = req(m, "POST", "/account/security", form, session, "")
	if w.Code != 200 || len(views) != 2 || views[1].Secret == "" {
		t.Fatal("missing enrollment view")
	}
	form.Set("action", "enable")
	form.Set("factor", totp(views[1].Secret, time.Now().Unix()/30))
	w = req(m, "POST", "/account/security", form, session, "")
	if w.Code != 200 || len(views) != 2 {
		t.Fatal("recovery display must not render workspace", w.Code)
	}
	body := w.Body.String()
	codes := regexp.MustCompile(`<li><code>([a-f0-9]{32})</code></li>`).FindAllStringSubmatch(body, -1)
	if len(codes) != 10 || !strings.Contains(body, "Save your recovery codes") || strings.Contains(body, "class=\"sidebar\"") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("incorrect recovery code view")
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(session)
	if _, _, ok := p.Auth(r); ok {
		t.Fatal("old session survived enrollment")
	}
	// A recovery code can sign in, at which point admin policy options become visible.
	w = req(m, "GET", "/login", nil, nil, "")
	w = req(m, "POST", "/login", url.Values{
		"csrf":     {field(t, w.Body.String(), "csrf")},
		"username": {"admin"}, "password": {"a-long-test-password"}, "factor": {codes[0][1]},
	}, w.Result().Cookies()[0], "")
	session = nil
	for _, c := range w.Result().Cookies() {
		if c.Name == "tunnelbun_session" && c.Value != "" {
			session = c
		}
	}
	if session == nil {
		t.Fatal("recovery login failed")
	}
	w = req(m, "GET", "/account/security", nil, session, "")
	if w.Code != 200 || len(views) != 3 || !views[2].Enabled || !views[2].CanManagePolicy || views[2].Remaining != 9 || len(views[2].Codes) != 0 || views[2].Secret != "" {
		t.Fatal("unexpected enabled view")
	}
}
