package identity

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"tunnelbun/internal/core"
)

type Session struct {
	Username, CSRF string
	Version        uint64
	Expires        time.Time
	AuthTime       int64
	MFA            bool
}
type request struct {
	ClientID, Redirect, State, Nonce, Challenge, Scope, Username string
	SessionBinding                                               string
	ClientVersion, UserVersion                                   uint64
	AuthTime                                                     int64
	MFA                                                          bool
	Expires                                                      time.Time
}
type access struct {
	Request request
	Expires time.Time
}
type Provider struct {
	Store *Store
	// RenderAccountSecurity is configured by the controller before serving requests.
	RenderAccountSecurity func(http.ResponseWriter, SecurityView, int)
	Issuer                string
	secure                bool
	mu                    sync.Mutex
	sessions              map[string]Session
	requests, codes       map[string]request
	tokens                map[string]access
	loginCSRF             map[string]time.Time
	mfaPending            map[string]mfaPending
	attempts              map[string]int
	total                 int
	window                time.Time
	kdf                   chan struct{}
}

func New(s *Store, issuer string) (*Provider, error) {
	u, e := url.Parse(issuer)
	if e != nil || !ValidRedirect(issuer) || u.Path != "" && u.Path != "/" || u.RawQuery != "" {
		return nil, errors.New("BASE_URL must be an HTTPS origin (HTTP loopback allowed)")
	}
	return &Provider{Store: s, Issuer: strings.TrimRight(issuer, "/"), secure: u.Scheme == "https", sessions: map[string]Session{}, requests: map[string]request{}, codes: map[string]request{}, tokens: map[string]access{}, loginCSRF: map[string]time.Time{}, mfaPending: map[string]mfaPending{}, attempts: map[string]int{}, kdf: make(chan struct{}, 4)}, nil
}
func (p *Provider) Register(m *http.ServeMux) {
	m.HandleFunc("GET /account/security", p.securityPage)
	m.HandleFunc("POST /account/security", p.securityAction)
	m.HandleFunc("GET /login", p.loginForm)
	m.HandleFunc("POST /login", p.login)
	m.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	m.HandleFunc("GET /oidc/jwks", p.jwks)
	m.HandleFunc("GET /oidc/authorize", p.authorize)
	m.HandleFunc("POST /oidc/authorize", p.consent)
	m.HandleFunc("POST /oidc/token", p.token)
	m.HandleFunc("POST /oidc/revoke", p.revoke)
	m.HandleFunc("GET /oidc/userinfo", p.userinfo)
	m.HandleFunc("POST /oidc/userinfo", p.userinfo)
}
func (p *Provider) cookie(w http.ResponseWriter, name, v string, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: v, Path: "/", HttpOnly: true, Secure: p.secure, SameSite: http.SameSiteLaxMode, MaxAge: age})
}
func (p *Provider) clean() {
	now := time.Now()
	for k, v := range p.mfaPending {
		if !now.Before(v.Expires) {
			delete(p.mfaPending, k)
		}
	}
	for k, v := range p.sessions {
		if !now.Before(v.Expires) {
			delete(p.sessions, k)
		}
	}
	for k, v := range p.requests {
		if !now.Before(v.Expires) {
			delete(p.requests, k)
		}
	}
	for k, v := range p.codes {
		if !now.Before(v.Expires) {
			delete(p.codes, k)
		}
	}
	for k, v := range p.tokens {
		if !now.Before(v.Expires) {
			delete(p.tokens, k)
		}
	}
	for k, v := range p.loginCSRF {
		if !now.Before(v) {
			delete(p.loginCSRF, k)
		}
	}
}
func (p *Provider) Auth(r *http.Request) (Session, User, bool) {
	s, u, ok := p.securityAuth(r)
	return s, u, ok && (!p.Store.MFARequired() || s.MFA) && (u.MFASecret == "" || s.MFA)
}

// securityAuth permits a password-only session exclusively on the enrollment page.
func (p *Provider) securityAuth(r *http.Request) (Session, User, bool) {
	c, e := r.Cookie("tunnelbun_session")
	if e != nil {
		return Session{}, User{}, false
	}
	p.mu.Lock()
	s, ok := p.sessions[core.Hash(c.Value)]
	p.mu.Unlock()
	if !ok || !time.Now().Before(s.Expires) {
		return Session{}, User{}, false
	}
	u, ok := p.Store.User(s.Username)
	return s, u, ok && u.CanLogin() && u.Version == s.Version
}
func (p *Provider) Logout(w http.ResponseWriter, r *http.Request) {
	if c, e := r.Cookie("tunnelbun_session"); e == nil {
		p.mu.Lock()
		delete(p.sessions, core.Hash(c.Value))
		p.mu.Unlock()
	}
	p.cookie(w, "tunnelbun_session", "", -1)
}

var loginTemplate = template.Must(template.New("login").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Sign in · Tunnelbun</title><link rel="stylesheet" href="/style.css"><link rel="icon" type="image/svg+xml" href="/brand/favicon.svg"></head><body><a class="skip" href="#main">Skip to content</a><header class="top"><a class="brand" href="/"><img src="/brand/bun-icon.svg" alt="" width="40" height="40"><span>tunnelbun</span></a><a href="/docs">Documentation</a></header><main id="main" tabindex="-1"><section class="login"><img class="login-bun" src="/brand/bun-hello.svg" alt="" width="96" height="96"><h1>Sign in</h1><p class="muted">Welcome to your private network.</p>{{if .Notice}}<aside class="notice" role="status">{{.Notice}}</aside>{{end}}{{if .Error}}<aside class="error" role="alert">{{.Error}}</aside>{{end}}<form method="post" action="/login"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="request" value="{{.Request}}"><input type="hidden" name="return_to" value="{{.ReturnTo}}"><input type="hidden" name="retry" value="{{.Retry}}"><label>Username<input name="username" autocomplete="username" required></label><label>Password<input type="password" name="password" autocomplete="current-password" required></label><label>Authenticator or recovery code (if enabled)<input name="factor" autocomplete="one-time-code"></label><button>Sign in</button></form></section></main></body></html>`))
var consentTemplate = template.Must(template.New("consent").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Authorise · Tunnelbun</title><link rel="stylesheet" href="/style.css"><link rel="icon" type="image/svg+xml" href="/brand/favicon.svg"></head><body><a class="skip" href="#main">Skip to content</a><header class="top"><a class="brand" href="/"><img src="/brand/bun-icon.svg" alt="" width="40" height="40"><span>tunnelbun</span></a><a href="/docs">Documentation</a></header><main id="main" tabindex="-1"><section class="login"><h1>Authorise application</h1><p><strong>{{.Client}}</strong> requests access as {{.Username}}.</p><p>Redirect: <code>{{.Redirect}}</code></p><p>Requested scopes: {{.Scope}}</p><form method="post" action="/oidc/authorize"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="request" value="{{.Request}}"><button name="decision" value="allow">Allow</button> <button class="quiet" name="decision" value="deny">Deny</button></form></section></main></body></html>`))

func (p *Provider) showLogin(w http.ResponseWriter, id, msg string, status int, next, retry string) {
	if id != "" {
		next = ""
	}
	next = BrowserReturn(next)
	notice := ""
	if retry == "1" {
		notice = "Please sign in again. Your previous action was not submitted; return to the page and try again."
	} else {
		retry = ""
	}
	w.Header().Set("Cache-Control", "no-store")
	csrf, e := core.Secret()
	if e != nil {
		http.Error(w, "unavailable", 500)
		return
	}
	p.mu.Lock()
	p.clean()
	if len(p.loginCSRF) >= 2048 {
		p.mu.Unlock()
		http.Error(w, "try later", 429)
		return
	}
	p.loginCSRF[core.Hash(csrf)] = time.Now().Add(10 * time.Minute)
	p.mu.Unlock()
	p.cookie(w, "tunnelbun_login", csrf, 600)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = loginTemplate.Execute(w, map[string]string{"CSRF": csrf, "Request": id, "Error": msg, "ReturnTo": next, "Retry": retry, "Notice": notice})
}
func (p *Provider) loginForm(w http.ResponseWriter, r *http.Request) {
	if s, _, ok := p.securityAuth(r); ok && !s.MFA && p.Store.MFARequired() {
		http.Redirect(w, r, "/account/security", 303)
		return
	}
	p.showLogin(w, r.URL.Query().Get("request"), "", 200, r.URL.Query().Get("return_to"), r.URL.Query().Get("retry"))
}
func (p *Provider) login(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if r.ParseForm() != nil || !unique(r.PostForm) {
		http.Error(w, "bad form", 400)
		return
	}
	c, e := r.Cookie("tunnelbun_login")
	csrf := r.PostForm.Get("csrf")
	if e != nil || csrf == "" || subtle.ConstantTimeCompare([]byte(c.Value), []byte(csrf)) != 1 {
		p.showLogin(w, r.PostForm.Get("request"), "The sign-in form expired or is invalid. Try again.", 403, r.PostForm.Get("return_to"), r.PostForm.Get("retry"))
		return
	}
	name := normalize(r.PostForm.Get("username"))
	p.mu.Lock()
	p.clean()
	_, ok := p.loginCSRF[core.Hash(csrf)]
	delete(p.loginCSRF, core.Hash(csrf))
	if !ok {
		p.mu.Unlock()
		p.showLogin(w, r.PostForm.Get("request"), "The sign-in form expired. Try again.", 403, r.PostForm.Get("return_to"), r.PostForm.Get("retry"))
		return
	}
	if time.Since(p.window) >= time.Minute {
		p.window = time.Now()
		p.attempts = map[string]int{}
		p.total = 0
	}
	if p.total >= 60 || p.attempts[name] >= 5 {
		p.mu.Unlock()
		http.Error(w, "try again later", 429)
		return
	}
	p.total++
	p.attempts[name]++
	p.mu.Unlock()
	select {
	case p.kdf <- struct{}{}:
	default:
		http.Error(w, "try later", 429)
		return
	}
	u, ok := p.Store.Authenticate(name, r.PostForm.Get("password"))
	<-p.kdf
	if !ok {
		p.showLogin(w, r.PostForm.Get("request"), "Invalid credentials", 401, r.PostForm.Get("return_to"), r.PostForm.Get("retry"))
		return
	}
	if u.MFASecret != "" {
		if p.Store.consumeFactor(u, r.PostForm.Get("factor")) != nil {
			p.showLogin(w, r.PostForm.Get("request"), "Invalid credentials or security code", 401, r.PostForm.Get("return_to"), r.PostForm.Get("retry"))
			return
		}
	}
	if !p.startSession(w, r, u, nil, u.MFASecret != "") {
		http.Error(w, "try later", 503)
		return
	}
	p.cookie(w, "tunnelbun_login", "", -1)
	if p.Store.MFARequired() && u.MFASecret == "" {
		http.Redirect(w, r, "/account/security", 303)
		return
	}
	id := r.PostForm.Get("request")
	if id == "tunnelbun-automation" {
		http.Redirect(w, r, "/automation", 303)
		return
	}
	if id == "tunnelbun-agent" {
		http.Redirect(w, r, "/connect?platform=agent", 303)
		return
	}
	if net, ok := strings.CutPrefix(id, "tunnelbun-agent:"); ok && core.ValidNetworkID(net) {
		http.Redirect(w, r, "/connect?platform=agent&network="+url.QueryEscape(net), 303)
		return
	}
	if id == "tunnelbun-rtc" {
		http.Redirect(w, r, "/rtc", 303)
		return
	}
	if room, ok := strings.CutPrefix(id, "tunnelbun-rtc:"); ok {
		if raw, e := base64.RawURLEncoding.DecodeString(room); e == nil && len(raw) == 32 && len(room) == 43 {
			http.Redirect(w, r, "/rtc/"+room, 303)
			return
		}
	}
	if id == "tunnelbun-onboarding" {
		http.Redirect(w, r, "/onboarding", 303)
		return
	}
	if id == "tunnelbun-join" {
		http.Redirect(w, r, "/join", 303)
		return
	}
	if net, ok := strings.CutPrefix(id, "tunnelbun-connect:"); ok && core.ValidNetworkID(net) {
		http.Redirect(w, r, "/connect?network="+url.QueryEscape(net), 303)
		return
	}
	if code, ok := strings.CutPrefix(id, "tunnelbun-activate:"); ok && ValidDeviceCode(code) {
		http.Redirect(w, r, "/activate?code="+url.QueryEscape(code), 303)
		return
	}
	if id == "tunnelbun-activate" || id == "tunnelbun-connect" || id == "tunnelbun-devices" {
		if id == "tunnelbun-activate" {
			http.Redirect(w, r, "/activate", 303)
		} else if id == "tunnelbun-devices" {
			http.Redirect(w, r, "/my-devices", 303)
		} else {
			http.Redirect(w, r, "/connect", 303)
		}
		return
	}
	if id != "" {
		http.Redirect(w, r, "/oidc/authorize?request="+url.QueryEscape(id), 303)
		return
	}
	if next := BrowserReturn(r.PostForm.Get("return_to")); next != "" {
		http.Redirect(w, r, next, 303)
		return
	}
	http.Redirect(w, r, "/", 303)
}

// StartSession is for trusted handlers that have already authenticated or created a user.
func (p *Provider) StartSession(w http.ResponseWriter, r *http.Request, u User) bool {
	if u.MFASecret != "" {
		return false
	}
	return p.startSession(w, r, u, nil, false)
}

// ContinueSession rotates the cookie after an authorised membership change without extending authentication age.
func (p *Provider) ContinueSession(w http.ResponseWriter, r *http.Request, u User, previous Session) bool {
	return p.startSession(w, r, u, &previous, previous.MFA)
}
func (p *Provider) startSession(w http.ResponseWriter, r *http.Request, u User, previous *Session, mfa bool) bool {
	current, ok := p.Store.User(u.Username)
	if !ok || !current.CanLogin() || current.Version != u.Version || current.ID != u.ID {
		return false
	}
	sid, e := core.Secret()
	if e != nil {
		return false
	}
	token, e := core.Secret()
	if e != nil {
		return false
	}
	p.mu.Lock()
	p.clean()
	now := time.Now()
	expires := now.Add(8 * time.Hour)
	if !mfa && p.Store.MFARequired() {
		expires = now.Add(10 * time.Minute)
	}
	authTime := now.Unix()
	c, cookieErr := r.Cookie("tunnelbun_session")
	if previous != nil {
		if cookieErr != nil || previous.Username != u.Username || p.sessions[core.Hash(c.Value)] != *previous || !now.Before(previous.Expires) {
			p.mu.Unlock()
			return false
		}
		expires = previous.Expires
		authTime = previous.AuthTime
	}
	if cookieErr == nil {
		delete(p.sessions, core.Hash(c.Value))
	}
	if len(p.sessions) >= 2048 {
		p.mu.Unlock()
		return false
	}
	p.sessions[core.Hash(sid)] = Session{Username: u.Username, CSRF: token, Version: u.Version, Expires: expires, AuthTime: authTime, MFA: mfa}
	p.mu.Unlock()
	p.cookie(w, "tunnelbun_session", sid, max(1, int(time.Until(expires).Seconds())))
	return true
}
func ValidDeviceCode(code string) bool {
	if len(code) != 11 || code[5] != '-' {
		return false
	}
	for i, c := range code {
		if i == 5 {
			continue
		}
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}
func jsonOut(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func (p *Provider) discovery(w http.ResponseWriter, r *http.Request) {
	jsonOut(w, 200, map[string]any{"issuer": p.Issuer, "authorization_endpoint": p.Issuer + "/oidc/authorize", "token_endpoint": p.Issuer + "/oidc/token", "revocation_endpoint": p.Issuer + "/oidc/revoke", "revocation_endpoint_auth_methods_supported": []string{"none", "client_secret_basic", "client_secret_post"}, "authorization_response_iss_parameter_supported": true, "userinfo_endpoint": p.Issuer + "/oidc/userinfo", "jwks_uri": p.Issuer + "/oidc/jwks", "response_types_supported": []string{"code"}, "response_modes_supported": []string{"query"}, "grant_types_supported": []string{"authorization_code"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"}, "token_endpoint_auth_methods_supported": []string{"none", "client_secret_basic", "client_secret_post"}, "code_challenge_methods_supported": []string{"S256"}, "scopes_supported": []string{"openid", "profile", "email", "groups"}, "claims_supported": []string{"iss", "sub", "aud", "exp", "iat", "auth_time", "amr", "nonce", "at_hash", "name", "preferred_username", "email", "email_verified", "groups"}})
}
func (p *Provider) jwks(w http.ResponseWriter, r *http.Request) {
	keys := []map[string]string{}
	for _, k := range p.Store.verificationKeys(time.Now()) {
		keys = append(keys, map[string]string{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": signingID(k), "n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes())})
	}
	jsonOut(w, 200, map[string]any{"keys": keys})
}
func isChallenge(s string) bool {
	b, e := base64.RawURLEncoding.Strict().DecodeString(s)
	return e == nil && len(b) == 32 && len(s) == 43
}
func validVerifier(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~", c)) {
			return false
		}
	}
	return true
}
func unique(q url.Values) bool {
	for _, v := range q {
		if len(v) != 1 {
			return false
		}
	}
	return true
}
func (p *Provider) redirectResult(w http.ResponseWriter, r *http.Request, a request, values url.Values) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	u, _ := url.Parse(a.Redirect)
	q := u.Query()
	q.Set("iss", p.Issuer)
	for k, v := range values {
		q[k] = v
	}
	if a.State != "" {
		q.Set("state", a.State)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), 303)
}
func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || !unique(q) {
		http.Error(w, "duplicate parameters", 400)
		return
	}
	id := q.Get("request")
	if id == "" {
		c, ok := p.Store.Client(q.Get("client_id"))
		if !ok || q.Get("redirect_uri") != c.RedirectURI {
			http.Error(w, "invalid client or redirect", 400)
			return
		}
		a := request{ClientID: c.ID, ClientVersion: c.Version, Redirect: c.RedirectURI, State: q.Get("state"), Nonce: q.Get("nonce"), Challenge: q.Get("code_challenge"), Scope: strings.Join(strings.Fields(q.Get("scope")), " "), Expires: time.Now().Add(10 * time.Minute)}
		errcode := ""
		if q.Get("response_type") != "code" {
			errcode = "unsupported_response_type"
		} else if !isChallenge(a.Challenge) || q.Get("code_challenge_method") != "S256" || len(a.State) > 1024 || len(a.Nonce) > 1024 || a.State == "" || q.Get("response_mode") != "" && q.Get("response_mode") != "query" {
			errcode = "invalid_request"
		} else if !contains(strings.Fields(a.Scope), "openid") {
			errcode = "invalid_scope"
		}
		for _, v := range strings.Fields(a.Scope) {
			if !contains([]string{"openid", "profile", "email", "groups"}, v) {
				errcode = "invalid_scope"
			}
		}
		for _, v := range []string{"prompt", "max_age", "request_uri", "claims", "id_token_hint"} {
			if q.Has(v) {
				errcode = "invalid_request"
			}
		}
		if errcode != "" {
			p.redirectResult(w, r, a, url.Values{"error": {errcode}})
			return
		}
		var e error
		id, e = core.Secret()
		if e != nil {
			http.Error(w, "unavailable", 500)
			return
		}
		p.mu.Lock()
		p.clean()
		if len(p.requests) >= 2048 {
			p.mu.Unlock()
			http.Error(w, "try later", 429)
			return
		}
		p.requests[id] = a
		p.mu.Unlock()
	}
	p.mu.Lock()
	p.clean()
	a, ok := p.requests[id]
	p.mu.Unlock()
	if !ok {
		http.Error(w, "expired request", 400)
		return
	}
	s, u, ok := p.Auth(r)
	if !ok {
		http.Redirect(w, r, "/login?request="+url.QueryEscape(id), 303)
		return
	}
	c, ok := p.Store.Client(a.ClientID)
	if !ok || c.Version != a.ClientVersion {
		http.Error(w, "client revoked", 400)
		return
	}
	p.mu.Lock()
	current, stillPending := p.requests[id]
	if !stillPending || !time.Now().Before(current.Expires) {
		p.mu.Unlock()
		http.Error(w, "expired request", 400)
		return
	}
	a = current
	a.Username = u.Username
	a.UserVersion = u.Version
	a.SessionBinding = core.Hash(s.CSRF)
	a.AuthTime = s.AuthTime
	a.MFA = s.MFA
	p.requests[id] = a
	p.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Some browsers apply form-action to the post-consent redirect as well.
	redirectURL, _ := url.Parse(a.Redirect)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self' "+redirectURL.Scheme+"://"+redirectURL.Host+"; frame-ancestors 'none'; base-uri 'none'")
	_ = consentTemplate.Execute(w, map[string]string{"Client": c.Name + " (" + c.ID + ")", "Username": u.Username, "Scope": a.Scope, "Redirect": a.Redirect, "CSRF": s.CSRF, "Request": id})
}
func (p *Provider) consent(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	s, u, ok := p.Auth(r)
	if !ok {
		// The consent request is bound to the original session. Never replay
		// it after login; the client must initiate authorization again.
		http.Redirect(w, r, BrowserLoginURL("/", true), http.StatusSeeOther)
		return
	}
	if r.ParseForm() != nil || !unique(r.PostForm) || r.PostForm.Get("csrf") != s.CSRF {
		http.Error(w, "Consent form could not be verified. Reopen the application to authorise again.", 403)
		return
	}
	id := r.PostForm.Get("request")
	p.mu.Lock()
	p.clean()
	a, ok := p.requests[id]
	if !ok || a.Username != u.Username || a.UserVersion != u.Version || a.AuthTime != s.AuthTime || a.MFA != s.MFA || a.SessionBinding != core.Hash(s.CSRF) {
		p.mu.Unlock()
		http.Error(w, "invalid request", 400)
		return
	}
	delete(p.requests, id)
	c, ok := p.Store.Client(a.ClientID)
	if !ok || c.Version != a.ClientVersion {
		p.mu.Unlock()
		http.Error(w, "client revoked", 400)
		return
	}
	if r.PostForm.Get("decision") != "allow" {
		p.mu.Unlock()
		p.redirectResult(w, r, a, url.Values{"error": {"access_denied"}})
		return
	}
	code, e := core.Secret()
	if e != nil || len(p.codes) >= 4096 {
		p.mu.Unlock()
		http.Error(w, "try later", 503)
		return
	}
	a.Expires = time.Now().Add(2 * time.Minute)
	p.codes[core.Hash(code)] = a
	p.mu.Unlock()
	p.redirectResult(w, r, a, url.Values{"code": {code}})
}
func (p *Provider) claims(u User, scope string) map[string]any {
	m := map[string]any{"sub": u.ID}
	ss := strings.Fields(scope)
	if contains(ss, "profile") {
		m["name"] = u.Name
		m["preferred_username"] = u.Username
	}
	if contains(ss, "email") {
		m["email"] = u.Email
		m["email_verified"] = false
	}
	if contains(ss, "groups") {
		g := append([]string{}, u.Groups...)
		m["groups"] = g
	}
	return m
}
func (p *Provider) sign(v map[string]any) (string, error) {
	key := p.Store.activeSigningKey()
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": signingID(&key.PublicKey), "typ": "JWT"})
	b, e := json.Marshal(v)
	if e != nil {
		return "", e
	}
	s := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(s))
	sig, e := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if e != nil {
		return "", e
	}
	return s + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
func tokenErr(w http.ResponseWriter, status int, e string) {
	jsonOut(w, status, map[string]string{"error": e})
}
func (p *Provider) authenticateClient(w http.ResponseWriter, r *http.Request) (Client, bool) {
	f := r.PostForm
	id, secret, basic := r.BasicAuth()
	if len(r.Header.Values("Authorization")) > 1 || (r.Header.Get("Authorization") != "" && !basic) {
		tokenErr(w, 400, "invalid_request")
		return Client{}, false
	}
	if basic {
		if f.Has("client_id") || f.Has("client_secret") {
			tokenErr(w, 400, "invalid_request")
			return Client{}, false
		}
		var e error
		id, e = url.QueryUnescape(id)
		if e != nil {
			tokenErr(w, 400, "invalid_client")
			return Client{}, false
		}
		secret, e = url.QueryUnescape(secret)
		if e != nil {
			tokenErr(w, 400, "invalid_client")
			return Client{}, false
		}
	} else {
		id = f.Get("client_id")
		secret = f.Get("client_secret")
	}
	c, ok := p.Store.Client(id)
	if !ok || c.Public && (basic || f.Has("client_secret")) || !c.Public && subtle.ConstantTimeCompare([]byte(c.SecretHash), []byte(core.Hash(secret))) != 1 {
		w.Header().Set("WWW-Authenticate", `Basic realm="Tunnelbun"`)
		tokenErr(w, 401, "invalid_client")
		return Client{}, false
	}
	return c, true
}

func parseOAuthForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && media == "application/x-www-form-urlencoded" && r.URL.RawQuery == "" && r.ParseForm() == nil && unique(r.PostForm)
}

// revoke invalidates opaque access tokens only. No refresh tokens are issued.
func (p *Provider) revoke(w http.ResponseWriter, r *http.Request) {
	if !parseOAuthForm(w, r) || r.PostForm.Get("token") == "" {
		tokenErr(w, 400, "invalid_request")
		return
	}
	c, ok := p.authenticateClient(w, r)
	if !ok {
		return
	}
	key := core.Hash(r.PostForm.Get("token"))
	p.mu.Lock()
	p.clean()
	if a, exists := p.tokens[key]; exists && a.Request.ClientID == c.ID && a.Request.ClientVersion == c.Version {
		delete(p.tokens, key)
	}
	p.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if !parseOAuthForm(w, r) {
		tokenErr(w, 400, "invalid_request")
		return
	}
	f := r.PostForm
	if f.Get("grant_type") != "authorization_code" {
		tokenErr(w, 400, "unsupported_grant_type")
		return
	}
	c, ok := p.authenticateClient(w, r)
	if !ok {
		return
	}
	id := c.ID
	v := f.Get("code_verifier")
	sum := sha256.Sum256([]byte(v))
	p.mu.Lock()
	p.clean()
	key := core.Hash(f.Get("code"))
	a, ok := p.codes[key]
	if !ok || a.ClientID != id || a.ClientVersion != c.Version || f.Get("redirect_uri") != a.Redirect || !validVerifier(v) || subtle.ConstantTimeCompare([]byte(a.Challenge), []byte(base64.RawURLEncoding.EncodeToString(sum[:]))) != 1 {
		p.mu.Unlock()
		tokenErr(w, 400, "invalid_grant")
		return
	}
	delete(p.codes, key)
	u, ok := p.Store.User(a.Username)
	if !ok || !u.CanLogin() || u.Version != a.UserVersion || (p.Store.MFARequired() && !a.MFA) {
		p.mu.Unlock()
		tokenErr(w, 400, "invalid_grant")
		return
	}
	t, e := core.Secret()
	if e != nil || len(p.tokens) >= 8192 {
		p.mu.Unlock()
		tokenErr(w, 503, "temporarily_unavailable")
		return
	}
	now := time.Now()
	p.tokens[core.Hash(t)] = access{a, now.Add(5 * time.Minute)}
	p.mu.Unlock()
	m := p.claims(u, a.Scope)
	m["iss"] = p.Issuer
	m["aud"] = id
	m["iat"] = now.Unix()
	m["exp"] = now.Add(5 * time.Minute).Unix()
	m["auth_time"] = a.AuthTime
	if a.MFA {
		m["amr"] = []string{"pwd", "mfa"}
	} else {
		m["amr"] = []string{"pwd"}
	}
	if a.Nonce != "" {
		m["nonce"] = a.Nonce
	}
	ah := sha256.Sum256([]byte(t))
	m["at_hash"] = base64.RawURLEncoding.EncodeToString(ah[:16])
	jwt, e := p.sign(m)
	if e != nil {
		p.mu.Lock()
		delete(p.tokens, core.Hash(t))
		p.mu.Unlock()
		tokenErr(w, 500, "server_error")
		return
	}
	jsonOut(w, 200, map[string]any{"access_token": t, "token_type": "Bearer", "expires_in": 300, "id_token": jwt, "scope": a.Scope})
}
func (p *Provider) userinfo(w http.ResponseWriter, r *http.Request) {
	scheme, t, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || t == "" || strings.ContainsAny(t, " \t\r\n") || len(r.Header.Values("Authorization")) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer`)
		tokenErr(w, 401, "invalid_token")
		return
	}
	p.mu.Lock()
	p.clean()
	a, ok := p.tokens[core.Hash(t)]
	p.mu.Unlock()
	if ok {
		u, exists := p.Store.User(a.Request.Username)
		c, clientExists := p.Store.Client(a.Request.ClientID)
		if exists && clientExists && u.CanLogin() && u.Version == a.Request.UserVersion && c.Version == a.Request.ClientVersion && (!p.Store.MFARequired() || a.Request.MFA) {
			jsonOut(w, 200, p.claims(u, a.Request.Scope))
			return
		}
	}
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	tokenErr(w, 401, "invalid_token")
}
