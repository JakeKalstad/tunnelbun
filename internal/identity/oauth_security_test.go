package identity

import (
	"tunnelbun/internal/core"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestOAuthRevocationIsolation(t *testing.T) {
	s, p := setup(t)
	const redirect = "http://127.0.0.1:8000/callback"
	if _, err := s.AddClient("admin", "public", "Public", redirect, true); err != nil {
		t.Fatal(err)
	}
	secret, err := s.AddClient("admin", "private", "Private", redirect, false)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := s.User("admin")
	seed := func(token, id string) {
		c, _ := s.Client(id)
		p.tokens[core.Hash(token)] = access{Request: request{ClientID: id, ClientVersion: c.Version, Username: u.Username, UserVersion: u.Version, Scope: "openid"}, Expires: time.Now().Add(time.Minute)}
	}
	seed("public-token", "public")
	seed("private-token", "private")
	m := http.NewServeMux()
	p.Register(m)
	post := func(path, body, media string, auth []string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Content-Type", media)
		for _, a := range auth {
			r.Header.Add("Authorization", a)
		}
		w := httptest.NewRecorder()
		m.ServeHTTP(w, r)
		return w
	}
	form := "application/x-www-form-urlencoded"
	basic := httptest.NewRequest("POST", "/", nil)
	basic.SetBasicAuth("private", secret)
	header := basic.Header.Get("Authorization")
	for _, tc := range []struct {
		name, path, body, media string
		auth                    []string
		status                  int
	}{
		{"foreign token", "/oidc/revoke", "client_id=public&token=private-token", form, nil, 200},
		{"wrong secret", "/oidc/revoke", "client_id=private&client_secret=bad&token=private-token", form, nil, 401},
		{"duplicate token", "/oidc/revoke", "client_id=public&token=public-token&token=x", form, nil, 400},
		{"query injection", "/oidc/revoke?token=x", "client_id=public&token=public-token", form, nil, 400},
		{"wrong content type", "/oidc/revoke", "client_id=public&token=public-token", "text/plain", nil, 400},
		{"conflicting auth", "/oidc/revoke", "client_id=private&token=private-token", form, []string{header}, 400},
		{"duplicate auth", "/oidc/revoke", "token=private-token", form, []string{header, header}, 400},
		{"malformed auth", "/oidc/revoke", "client_id=public&token=public-token", form, []string{"Bearer invalid"}, 400},
		{"public secret", "/oidc/revoke", "client_id=public&client_secret=&token=public-token", form, nil, 401},
		{"malformed form", "/oidc/revoke", "client_id=public&token=%ZZ", form, nil, 400},
		{"missing token", "/oidc/revoke", "client_id=public", form, nil, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := post(tc.path, tc.body, tc.media, tc.auth)
			if w.Code != tc.status {
				t.Fatalf("status %d: %s", w.Code, w.Body.String())
			}
			for _, token := range []string{"public-token", "private-token"} {
				if req(m, "GET", "/oidc/userinfo", nil, nil, token).Code != 200 {
					t.Fatal("unrelated token revoked")
				}
			}
		})
	}
	for _, tc := range []struct {
		token, body string
		auth        []string
	}{{"public-token", "client_id=public&token=public-token", nil}, {"private-token", "token=private-token", []string{header}}} {
		for i := 0; i < 2; i++ {
			w := post("/oidc/revoke", tc.body, form, tc.auth)
			if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal(w.Code, w.Body.String())
			}
		}
		if req(m, "GET", "/oidc/userinfo", nil, nil, tc.token).Code != 401 {
			t.Fatal("revoked token accepted")
		}
	}
}

func TestConsentSessionBinding(t *testing.T) {
	s, p := setup(t)
	_, err := s.AddClient("admin", "client", "Client", "http://127.0.0.1:8000/callback", true)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := s.User("admin")
	c, _ := s.Client("client")
	now := time.Now()
	a := Session{Username: u.Username, Version: u.Version, CSRF: "first", AuthTime: now.Unix(), Expires: now.Add(time.Minute)}
	b := a
	b.CSRF = "second"
	p.sessions[core.Hash("a")] = a
	p.sessions[core.Hash("b")] = b
	p.requests["request"] = request{Username: u.Username, UserVersion: u.Version, ClientID: c.ID, ClientVersion: c.Version, Redirect: c.RedirectURI, SessionBinding: core.Hash(a.CSRF), AuthTime: a.AuthTime, Expires: now.Add(time.Minute)}
	m := http.NewServeMux()
	p.Register(m)
	f := url.Values{"csrf": {"second"}, "request": {"request"}, "decision": {"allow"}}
	if w := req(m, "POST", "/oidc/authorize", f, &http.Cookie{Name: "tunnelbun_session", Value: "b"}, ""); w.Code != 400 {
		t.Fatal(w.Code, w.Body.String())
	}
	f.Set("csrf", "first")
	w := req(m, "POST", "/oidc/authorize", f, &http.Cookie{Name: "tunnelbun_session", Value: "a"}, "")
	if w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil || loc.Query().Get("iss") != p.Issuer || loc.Query().Get("code") == "" {
		t.Fatal("missing issuer or code", loc, err)
	}
	if w := req(m, "POST", "/oidc/authorize", f, &http.Cookie{Name: "tunnelbun_session", Value: "a"}, ""); w.Code != 400 {
		t.Fatal("consent replay accepted", w.Code)
	}
}
