package control

import (
	"context"
	"encoding/base64"
	"encoding/json"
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
	"tunnelbun/pkg/tunnelbunclient"
)

func TestOnboardingLifecycle(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if e := os.WriteFile(pw, []byte("a-long-test-password"), 0600); e != nil {
		t.Fatal(e)
	}
	st, e := testfixture.OpenNetworks(filepath.Join(dir, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	settings := Settings{BaseURL: "https://tunnelbun.local:8443", IdentityStore: testIdentity(t, filepath.Join(dir, "identity.json"), pw)}
	h, e := newServer(context.Background(), st, settings)
	if e != nil {
		t.Fatal(e)
	}
	type browser map[string]*http.Cookie
	call := func(b browser, method, path string, f url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(f.Encode()))
		r.Header.Set("User-Agent", "Android test phone")
		if method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for _, c := range b {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		for _, c := range w.Result().Cookies() {
			if c.MaxAge < 0 {
				delete(b, c.Name)
			} else {
				b[c.Name] = c
			}
		}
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
	login := func(b browser, name, location string) *httptest.ResponseRecorder {
		if location == "" {
			location = "/login"
		}
		u, e := url.Parse(location)
		if e != nil || u.Path != "/login" {
			t.Fatal("unexpected login location", location)
		}
		w := call(b, "GET", location, nil)
		return call(b, "POST", "/login", url.Values{"csrf": {csrf(w)}, "username": {name}, "password": {"a-long-test-password"}, "request": {u.Query().Get("request")}, "return_to": {u.Query().Get("return_to")}, "retry": {u.Query().Get("retry")}})
	}
	admin := browser{}
	if w := login(admin, "admin", ""); w.Code != 303 {
		t.Fatal(w.Code)
	}
	ac := csrf(call(admin, "GET", "/onboarding", nil))
	if w := call(admin, "POST", "/networks/create", url.Values{"csrf": {ac}, "id": {"office"}, "name": {"Office"}}); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	mint := func(net, recipient string) string {
		t.Helper()
		w := call(admin, "POST", "/onboarding/invite", url.Values{"csrf": {ac}, "network": {net}, "recipient": {recipient}, "ttl": {"24h"}})
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), settings.BaseURL+"/join/") {
			t.Fatal("wrong invitation origin")
		}
		m := regexp.MustCompile(`/join/([A-Za-z0-9_-]{43})`).FindStringSubmatch(w.Body.String())
		if len(m) != 2 {
			t.Fatal("missing link", w.Body.String())
		}
		return m[0]
	}
	link := mint("office", "alice")
	raw := strings.TrimPrefix(link, "/join/")
	b, e := os.ReadFile(filepath.Join(dir, "identity.json"))
	if e != nil || strings.Contains(string(b), raw) {
		t.Fatal("raw secret persisted", e)
	}
	if w := call(admin, "GET", "/onboarding", nil); strings.Contains(w.Body.String(), raw) {
		t.Fatal("secret redisplayed")
	}
	// Redeem after a restart; GET by a link scanner does not consume the invitation.
	settings.IdentityStore = testIdentity(t, filepath.Join(dir, "identity.json"), pw)
	h, e = newServer(context.Background(), st, settings)
	if e != nil {
		t.Fatal(e)
	}
	if w := login(admin, "admin", ""); w.Code != 303 {
		t.Fatal(w.Code)
	}
	ac = csrf(call(admin, "GET", "/onboarding", nil))
	scanner := browser{}
	if w := call(scanner, "GET", link, nil); w.Code != 303 || w.Header().Get("Location") != "/join" {
		t.Fatal(w.Code)
	}
	alice := browser{}
	call(alice, "GET", link, nil)
	if c := alice["tunnelbun_invite"]; c == nil || !c.Secure || !c.HttpOnly || c.Path != "/join" {
		t.Fatal("unsafe invite cookie")
	}
	w := call(alice, "GET", "/join", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Join Office") {
		t.Fatal(w.Code, w.Body.String())
	}
	form := url.Values{"invitation_id": {core.Hash(raw)}, "username": {"alice"}, "password": {"a-long-test-password"}, "confirm_password": {"a-long-test-password"}}
	if w := call(alice, "POST", "/join", form); w.Code != 403 {
		t.Fatal("csrf bypass", w.Code)
	}
	form.Set("csrf", csrf(w))
	form.Set("username", "bob")
	if w := call(alice, "POST", "/join", form); w.Code != 400 {
		t.Fatal("recipient bypass", w.Code)
	}
	form.Set("username", "alice")
	form.Set("csrf", csrf(call(alice, "GET", "/join", nil)))
	w = call(alice, "POST", "/join", form)
	if w.Code != 303 || w.Header().Get("Location") != "/connect?network=office" || alice["tunnelbun_session"] == nil {
		t.Fatal(w.Code, w.Body.String())
	}
	w = call(alice, "GET", "/connect?network=office&platform=linux", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "-network office") || strings.Contains(w.Body.String(), "-network home") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := call(alice, "GET", "/dns", nil); w.Code != 403 {
		t.Fatal("DNS privacy", w.Code)
	}
	if w := call(alice, "GET", "/identity", nil); w.Code != 403 {
		t.Fatal("admin escalation", w.Code)
	}
	if w := call(alice, "POST", "/onboarding/invite", url.Values{"csrf": {csrf(call(alice, "GET", "/connect", nil))}, "network": {"office"}, "ttl": {"24h"}}); w.Code != 403 {
		t.Fatal("non-admin minted invite", w.Code)
	}
	if w := call(scanner, "GET", "/join", nil); !strings.Contains(w.Body.String(), "Invitation unavailable") {
		t.Fatal("invitation replay")
	}
	// Reusable setup link has no grant and preserves network through sign-in.
	unauth := browser{}
	w = call(unauth, "GET", "/connect?network=office", nil)
	if w.Code != 303 {
		t.Fatal(w.Code)
	}
	w = login(unauth, "alice", w.Header().Get("Location"))
	if w.Header().Get("Location") != "/connect?network=office" {
		t.Fatal(w.Header())
	}
	w = call(alice, "GET", "/onboarding?network=office", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), settings.BaseURL+"/connect?network=office") {
		t.Fatal("wrong setup link origin", w.Code)
	}
	w = call(alice, "GET", "/onboarding?network=home", nil)
	if strings.Contains(w.Body.String(), "/connect?network=home") {
		t.Fatal("unauthorized setup link")
	}
	// Existing account can gain a second network only by explicit acceptance.
	link = mint("home", "alice")
	call(alice, "GET", link, nil)
	w = call(alice, "GET", "/join", nil)
	if !strings.Contains(w.Body.String(), "Continue as alice") {
		t.Fatal(w.Body.String())
	}
	w = call(alice, "POST", "/join", url.Values{"csrf": {csrf(w)}, "invitation_id": {core.Hash(strings.TrimPrefix(link, "/join/"))}})
	if w.Code != 303 || w.Header().Get("Location") != "/connect?network=home" {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := call(alice, "GET", "/connect?platform=linux", nil); !strings.Contains(w.Body.String(), "-network home") || !strings.Contains(w.Body.String(), "-network office") {
		t.Fatal("lost membership")
	}
	// Account creation cannot overwrite an existing account.
	link = mint("p2p", "alice")
	collision := browser{}
	call(collision, "GET", link, nil)
	w = call(collision, "GET", "/join", nil)
	form.Set("csrf", csrf(w))
	form.Set("invitation_id", core.Hash(strings.TrimPrefix(link, "/join/")))
	if w := call(collision, "POST", "/join", form); w.Code != 400 {
		t.Fatal("account overwrite", w.Code)
	}
	// Revocation, and direct device approval URL preserves code across login.
	id := core.Hash(strings.TrimPrefix(link, "/join/"))
	if w := call(admin, "POST", "/onboarding/revoke", url.Values{"csrf": {ac}, "id": {id}}); w.Code != 303 {
		t.Fatal(w.Code)
	}
	if w := call(collision, "GET", "/join", nil); !strings.Contains(w.Body.String(), "Invitation unavailable") {
		t.Fatal("revoked invite usable")
	}
	key := base64.StdEncoding.EncodeToString(append([]byte{1}, make([]byte, 31)...))
	payload, _ := json.Marshal(tunnelbunclient.Request{Name: "test-pc", Network: "office", PublicKey: key})
	req := httptest.NewRequest("POST", "/api/v1/device/start", strings.NewReader(string(payload)))
	// Even behind a proxy or when the incoming Host is numeric, the
	// activation URL must use the configured, TLS-verified mDNS origin.
	req.Host = "192.168.0.24:8443"
	req.Header.Set("X-Forwarded-Host", "untrusted.example")
	wr := httptest.NewRecorder()
	h.ServeHTTP(wr, req)
	var challenge tunnelbunclient.Challenge
	if wr.Code != 200 || json.Unmarshal(wr.Body.Bytes(), &challenge) != nil || challenge.VerificationURI != settings.BaseURL+"/activate" || challenge.VerificationURIComplete != settings.BaseURL+"/activate?code="+url.QueryEscape(challenge.UserCode) {
		t.Fatal(wr.Code, wr.Body.String())
	}
	other := browser{}
	w = call(other, "GET", "/activate?code="+challenge.UserCode, nil)
	w = login(other, "alice", w.Header().Get("Location"))
	if w.Header().Get("Location") != "/activate?code="+challenge.UserCode {
		t.Fatal(w.Header())
	}
	w = call(other, "GET", w.Header().Get("Location"), nil)
	if !strings.Contains(w.Body.String(), fmt.Sprintf(`value="%s"`, challenge.UserCode)) {
		t.Fatal("code not prefilled")
	}
}
