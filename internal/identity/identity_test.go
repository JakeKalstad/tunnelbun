package identity

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
)

func setup(t *testing.T) (*Store, *Provider) {
	t.Helper()
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if e := os.WriteFile(pw, []byte("a-long-test-password"), 0600); e != nil {
		t.Fatal(e)
	}
	s, e := Open(filepath.Join(dir, "identity.json"), "admin", pw)
	if e != nil {
		t.Fatal(e)
	}
	p, e := New(s, "http://127.0.0.1:8080")
	if e != nil {
		t.Fatal(e)
	}
	return s, p
}
func TestPBKDF2(t *testing.T) {
	if got := hex.EncodeToString(derive("password", []byte("salt"), 2)); got != "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43" {
		t.Fatal(got)
	}
}
func TestImportAndPersistence(t *testing.T) {
	s, p := setup(t)
	raw := []byte("dn: uid=alice,dc=example,dc=com\nuid: alice\ncn:: QWxpY2U=\nmail: alice@example.com\nmemberOf: cn=staff,dc=example,\n dc=com\n\n")
	rows, e := parseLDIF(raw, "uid")
	if e != nil || len(rows) != 1 || rows[0].Name != "Alice" || rows[0].MemberOf[0] != "cn=staff,dc=example,dc=com" {
		t.Fatalf("%+v %v", rows, e)
	}
	if n, e := s.ImportLDAP("admin", "ldaps://example.com", rows); e != nil || n != 1 {
		t.Fatal(n, e)
	}
	u, _ := s.User("alice")
	if u.CanLogin() || u.Admin() || len(u.Groups) != 1 {
		t.Fatal(u)
	}
	if _, e = s.ImportLDAP("admin", "ldaps://other.example.com", rows); e == nil {
		t.Fatal("source collision accepted")
	}
	if e = s.EditUser("admin", "admin", "admin", "", "", nil, true); e == nil {
		t.Fatal("last admin disabled")
	}
	if e = s.EditUser("admin", "alice", "Alice", "alice@example.com", "a-long-test-password", u.Groups, false); e != nil {
		t.Fatal(e)
	}
	if _, ok := s.Authenticate("alice", "a-long-test-password"); !ok {
		t.Fatal("local password not usable")
	}
	s2, e := Open(s.path, "", "")
	if e != nil {
		t.Fatal(e)
	}
	p2, e := New(s2, p.Issuer)
	if e != nil || signingID(&p.Store.activeSigningKey().PublicKey) != signingID(&p2.Store.activeSigningKey().PublicKey) {
		t.Fatal("key not stable")
	}
	u2, _ := s2.User("alice")
	if u2.ID != u.ID {
		t.Fatal("subject not stable")
	}
	if s.Snapshot().Users[0].PasswordHash != "" {
		t.Fatal("secret in snapshot")
	}
}
func field(t *testing.T, body, name string) string {
	t.Helper()
	m := regexp.MustCompile(`name="` + name + `" value="([^"]+)"`).FindStringSubmatch(body)
	if len(m) != 2 {
		t.Fatalf("missing %s: %s", name, body)
	}
	return m[1]
}
func req(m http.Handler, method, path string, f url.Values, c *http.Cookie, bearer string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(f.Encode()))
	if method == "POST" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if c != nil {
		r.AddCookie(c)
	}
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	m.ServeHTTP(w, r)
	return w
}
func TestOIDCFlow(t *testing.T) {
	s, p := setup(t)
	_, e := s.AddClient("admin", "kubernetes", "Kubernetes", "http://127.0.0.1:8000/callback", true)
	if e != nil {
		t.Fatal(e)
	}
	m := http.NewServeMux()
	p.Register(m)
	w := req(m, "GET", "/.well-known/openid-configuration", nil, nil, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), p.Issuer) {
		t.Fatal(w.Code, w.Body.String())
	}
	w = req(m, "GET", "/oidc/jwks", nil, nil, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), signingID(&p.Store.activeSigningKey().PublicKey)) {
		t.Fatal(w.Code, w.Body.String())
	}
	v := strings.Repeat("a", 43)
	h := sha256.Sum256([]byte(v))
	q := url.Values{"client_id": {"kubernetes"}, "redirect_uri": {"http://127.0.0.1:8000/callback"}, "response_type": {"code"}, "scope": {"openid profile groups email"}, "state": {"state-123"}, "nonce": {"nonce-123"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(h[:])}, "code_challenge_method": {"S256"}}
	bad := url.Values{}
	for k, x := range q {
		bad[k] = x
	}
	bad.Set("redirect_uri", "https://evil.example/callback")
	if w = req(m, "GET", "/oidc/authorize?"+bad.Encode(), nil, nil, ""); w.Code != 400 || w.Header().Get("Location") != "" {
		t.Fatal("open redirect")
	}
	w = req(m, "GET", "/oidc/authorize?"+q.Encode(), nil, nil, "")
	if w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	w = req(m, "GET", w.Header().Get("Location"), nil, nil, "")
	csrf := field(t, w.Body.String(), "csrf")
	id := field(t, w.Body.String(), "request")
	c := w.Result().Cookies()[0]
	w = req(m, "POST", "/login", url.Values{"csrf": {csrf}, "username": {"admin"}, "password": {"a-long-test-password"}, "request": {id}}, c, "")
	if w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	var session *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == "tunnelbun_session" && c.Value != "" {
			session = c
		}
	}
	if session == nil {
		t.Fatal("no session")
	}
	w = req(m, "GET", w.Header().Get("Location"), nil, session, "")
	csrf = field(t, w.Body.String(), "csrf")
	w = req(m, "POST", "/oidc/authorize", url.Values{"csrf": {"invalid"}, "request": {id}, "decision": {"allow"}}, session, "")
	if w.Code != 403 {
		t.Fatal("CSRF accepted")
	}
	w = req(m, "POST", "/oidc/authorize", url.Values{"csrf": {csrf}, "request": {id}, "decision": {"allow"}}, session, "")
	if w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	if loc.Query().Get("state") != "state-123" {
		t.Fatal("state lost")
	}
	code := loc.Query().Get("code")
	f := url.Values{"grant_type": {"authorization_code"}, "client_id": {"kubernetes"}, "redirect_uri": {"http://127.0.0.1:8000/callback"}, "code": {code}, "code_verifier": {"wrong"}}
	w = req(m, "POST", "/oidc/token", f, nil, "")
	if w.Code != 400 {
		t.Fatal("invalid verifier accepted")
	}
	f.Set("code_verifier", v)
	w = req(m, "POST", "/oidc/token", f, nil, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var token map[string]any
	if e = json.Unmarshal(w.Body.Bytes(), &token); e != nil {
		t.Fatal(e)
	}
	jwt := strings.Split(token["id_token"].(string), ".")
	sig, _ := base64.RawURLEncoding.DecodeString(jwt[2])
	hash := sha256.Sum256([]byte(jwt[0] + "." + jwt[1]))
	if e = rsa.VerifyPKCS1v15(&s.key.PublicKey, crypto.SHA256, hash[:], sig); e != nil {
		t.Fatal(e)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(jwt[1])
	var claims map[string]any
	_ = json.Unmarshal(payload, &claims)
	if claims["aud"] != "kubernetes" || claims["iss"] != p.Issuer || claims["nonce"] != "nonce-123" || claims["groups"].([]any)[0] != AdminGroup || claims["exp"].(float64) <= float64(time.Now().Unix()) {
		t.Fatal(claims)
	}
	access := token["access_token"].(string)
	if w = req(m, "GET", "/oidc/userinfo", nil, nil, access); w.Code != 200 || !strings.Contains(w.Body.String(), AdminGroup) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = req(m, "POST", "/oidc/token", f, nil, ""); w.Code != 400 {
		t.Fatal("code replay accepted")
	}
	if e = s.DeleteClient("admin", "kubernetes"); e != nil {
		t.Fatal(e)
	}
	if w = req(m, "GET", "/oidc/userinfo", nil, nil, access); w.Code != 401 {
		t.Fatal("revoked client token accepted")
	}
}

func TestLDAPAdapter(t *testing.T) {
	dir := t.TempDir()
	script := `#!/bin/sh
[ "$LDAPTLS_REQCERT" = demand ] || exit 1
[ "$LDAPTLS_REQSAN" = demand ] || exit 1
[ "$LDAPREFERRALS" = off ] || exit 1
[ "$(cat /proc/self/fd/3)" = 'test-bind-password' ] || exit 1
printf 'dn: uid=alice,dc=example,dc=com\nuid: alice\ncn: Alice\nmemberOf: cn=staff,dc=example,dc=com\n\n'
`
	if e := os.WriteFile(filepath.Join(dir, "ldapsearch"), []byte(script), 0700); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	c := LDAPConfig{URL: "ldaps://example.com:636", BindDN: "cn=reader,dc=example,dc=com", Password: "test-bind-password", BaseDN: "dc=example,dc=com"}
	rows, e := SearchLDAP(context.Background(), c)
	if e != nil || len(rows) != 1 || rows[0].Username != "alice" {
		t.Fatal(rows, e)
	}
	c.URL = "ldap://example.com"
	if _, e = SearchLDAP(context.Background(), c); e == nil {
		t.Fatal("plaintext LDAP accepted")
	}
	var b limitedBuffer
	b.limit = 2
	if _, e = b.Write([]byte("abc")); e == nil {
		t.Fatal("limit not enforced")
	}
}

func TestMalformedOAuthRequests(t *testing.T) {
	_, p := setup(t)
	m := http.NewServeMux()
	p.Register(m)
	for _, path := range []string{"/oidc/authorize?client_id=x&bad=%ZZ", "/oidc/authorize?client_id=x&client_id=y"} {
		if w := req(m, "GET", path, nil, nil, ""); w.Code != 400 {
			t.Fatal(path, w.Code)
		}
	}
	for _, tc := range []struct{ path, media, auth string }{{"/oidc/token?x=y", "application/x-www-form-urlencoded", ""}, {"/oidc/token", "text/plain", ""}, {"/oidc/token", "application/x-www-form-urlencoded", "Bearer invalid"}} {
		r := httptest.NewRequest("POST", tc.path, strings.NewReader("grant_type=authorization_code"))
		r.Header.Set("Content-Type", tc.media)
		if tc.auth != "" {
			r.Header.Set("Authorization", tc.auth)
		}
		w := httptest.NewRecorder()
		m.ServeHTTP(w, r)
		if w.Code != 400 {
			t.Fatal(tc, w.Code)
		}
	}
}
