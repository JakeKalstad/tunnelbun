package identity

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"
	"tunnelbun/internal/core"
)

var mfaEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func totp(secret string, step int64) string {
	key, err := mfaEncoding.DecodeString(secret)
	if err != nil || len(key) != 20 || step < 0 {
		return ""
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(b[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[offset:])&0x7fffffff)%1000000)
}
func matchTOTP(secret, code string, last int64, now time.Time) (int64, bool) {
	if len(code) != 6 {
		return 0, false
	}
	step := now.Unix() / 30
	for _, n := range []int64{step, step - 1, step + 1} {
		if n > last && subtle.ConstantTimeCompare([]byte(totp(secret, n)), []byte(code)) == 1 {
			return n, true
		}
	}
	return 0, false
}
func applyFactor(u *User, code string) bool {
	code = strings.TrimSpace(code)
	if n, ok := matchTOTP(u.MFASecret, code, u.MFALast, time.Now()); ok {
		u.MFALast = n
		return true
	}
	hash := core.Hash(strings.ToLower(code))
	for i, h := range u.RecoveryHashes {
		if subtle.ConstantTimeCompare([]byte(h), []byte(hash)) == 1 {
			u.RecoveryHashes = append(u.RecoveryHashes[:i], u.RecoveryHashes[i+1:]...)
			return true
		}
	}
	return false
}
func (s *Store) consumeFactor(expected User, code string) error {
	if repo, ok := s.repository.(FactorRepository); ok {
		return s.consumeFactorDirect(repo, expected, code)
	}
	return s.changeAuthorized(expected.Username, "mfa.verify", expected.Username, false, func(d *data) error {
		u := d.Users[expected.Username]
		if u.Version != expected.Version || u.ID != expected.ID || u.MFASecret == "" || !applyFactor(&u, code) {
			return ErrInvalid
		}
		d.Users[u.Username] = u
		return nil
	})
}
func recoveryCodes() ([]string, []string, error) {
	codes, hashes := make([]string, 10), make([]string, 10)
	for i := range codes {
		var b [16]byte
		if _, e := rand.Read(b[:]); e != nil {
			return nil, nil, e
		}
		codes[i] = hex.EncodeToString(b[:])
		hashes[i] = core.Hash(codes[i])
	}
	return codes, hashes, nil
}

// Enrollment secrets are server-generated and held only in a short-lived signed-in session.
type mfaPending struct {
	Secret  string
	Version uint64
	Expires time.Time
}

// securityView exposes presentation state only; the identity provider remains
// responsible for authentication, authorization and all security mutations.
func (p *Provider) securityView(sess Session, u User) SecurityView {
	required := p.Store.MFARequired()
	return SecurityView{
		Title: "Account security", Section: "security",
		User: u.Username, CSRF: sess.CSRF, Admin: u.Admin(),
		Workspace: (!required || sess.MFA) && (u.MFASecret == "" || sess.MFA),
		Enabled:   u.MFASecret != "", Remaining: len(u.RecoveryHashes),
		Required: required, CanManagePolicy: u.Admin() && sess.MFA,
	}
}

func (p *Provider) securityPage(w http.ResponseWriter, r *http.Request) {
	sess, u, ok := p.securityAuth(r)
	if !ok {
		http.Redirect(w, r, BrowserLoginURL("/account/security", false), 303)
		return
	}
	p.securityRender(w, p.securityView(sess, u), http.StatusOK)
}
func (p *Provider) securityAction(w http.ResponseWriter, r *http.Request) {
	sess, u, ok := p.securityAuth(r)
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if !ok {
		http.Redirect(w, r, BrowserLoginURL("/account/security", true), 303)
		return
	}
	if r.ParseForm() != nil || sess.CSRF == "" || subtle.ConstantTimeCompare([]byte(sess.CSRF), []byte(r.PostForm.Get("csrf"))) != 1 {
		v := p.securityView(sess, u)
		v.Error = "This form could not be verified. Reload Account security and try again; no changes were saved."
		p.securityRender(w, v, http.StatusForbidden)
		return
	}
	showError := func(message string, status int) {
		v := p.securityView(sess, u)
		v.Error = message
		p.securityRender(w, v, status)
	}
	if r.PostForm.Get("action") == "sign-out" {
		p.Logout(w, r)
		http.Redirect(w, r, "/login", 303)
		return
	}
	p.mu.Lock()
	if time.Since(p.window) >= time.Minute {
		p.window = time.Now()
		p.attempts = map[string]int{}
		p.total = 0
	}
	if p.total >= 60 || p.attempts[u.Username] >= 5 {
		p.mu.Unlock()
		showError("Too many attempts. Please try again in a minute.", 429)
		return
	}
	p.total++
	p.attempts[u.Username]++
	p.mu.Unlock()
	select {
	case p.kdf <- struct{}{}:
	default:
		showError("Too many attempts. Please try again in a minute.", 429)
		return
	}
	valid := verifyPassword(u.PasswordHash, r.PostForm.Get("password"))
	<-p.kdf
	if !valid {
		showError("Invalid credentials. Check your current password and try again.", 403)
		return
	}
	action := r.PostForm.Get("action")
	if !sess.MFA && (u.MFASecret != "" || (p.Store.MFARequired() && action != "begin" && action != "enable")) {
		http.Error(w, "Enrollment required", 403)
		return
	}
	if action == "begin" && u.MFASecret == "" {
		var b [20]byte
		if _, e := rand.Read(b[:]); e != nil {
			http.Error(w, "Unavailable", 503)
			return
		}
		secret := mfaEncoding.EncodeToString(b[:])
		p.mu.Lock()
		p.clean()
		p.mfaPending[sess.CSRF] = mfaPending{secret, u.Version, time.Now().Add(5 * time.Minute)}
		p.mu.Unlock()
		v := p.securityView(sess, u)
		v.Secret = secret
		p.securityRender(w, v, http.StatusOK)
		return
	}
	if action == "policy-on" || action == "policy-off" {
		if !sess.MFA || !u.Admin() || p.Store.setMFAPolicy(u, r.PostForm.Get("factor"), action == "policy-on") != nil {
			http.Error(w, "Policy change rejected", 403)
			return
		}
		p.Logout(w, r)
		http.Redirect(w, r, "/login", 303)
		return
	}
	if action == "revoke-sessions" {
		e := p.Store.revokeSessions(u, r.PostForm.Get("factor"))
		if e != nil {
			showError("Credential revocation rejected. Check your current factor.", 403)
			return
		}
		p.Logout(w, r)
		http.Redirect(w, r, "/login", 303)
		return
	}
	if action != "enable" && action != "rotate" && action != "disable" {
		http.Error(w, "Invalid action", 400)
		return
	}
	p.mu.Lock()
	pending := p.mfaPending[sess.CSRF]
	delete(p.mfaPending, sess.CSRF)
	p.mu.Unlock()
	codes, hashes, e := recoveryCodes()
	if e != nil {
		http.Error(w, "Unavailable", 503)
		return
	}
	e = p.Store.changeAuthorized(u.Username, "mfa."+action, u.Username, false, func(d *data) error {
		current := d.Users[u.Username]
		if current.Version != u.Version || current.ID != u.ID {
			return ErrInvalid
		}
		if action == "disable" && d.MFARequired {
			return ErrInvalid
		}
		if action == "enable" {
			if current.MFASecret != "" || pending.Version != u.Version || !time.Now().Before(pending.Expires) {
				return ErrInvalid
			}
			n, ok := matchTOTP(pending.Secret, r.PostForm.Get("factor"), 0, time.Now())
			if !ok {
				return ErrInvalid
			}
			current.MFASecret = pending.Secret
			current.MFALast = n
		} else if current.MFASecret == "" || !applyFactor(&current, r.PostForm.Get("factor")) {
			return ErrInvalid
		}
		current.RecoveryHashes = hashes
		if action == "disable" {
			current.MFASecret = ""
			current.MFALast = 0
			current.RecoveryHashes = nil
		}
		current.Version++
		d.Users[u.Username] = current
		return nil
	})
	if e != nil {
		http.Error(w, "Security change rejected; start again", 403)
		return
	}
	p.Logout(w, r)
	if action == "disable" {
		http.Redirect(w, r, "/login", 303)
		return
	}
	p.securityRender(w, SecurityView{Title: "Recovery codes", Codes: codes}, http.StatusOK)
}

// ResetAdminMFA is an offline break-glass operation; callers must hold the state lock.
func (s *Store) ResetAdminMFA(username string) error {
	return s.ResetUserMFA(username, username)
}

// ResetUserMFA is offline only, under the controller state lock. The
// authenticated administrative actor and affected account are audited separately.
func (s *Store) ResetUserMFA(actor, username string) error {
	return s.change(actor, "mfa.offline-reset", username, func(d *data) error {
		u, ok := d.Users[username]
		if !ok || !u.CanLogin() {
			return ErrInvalid
		}
		u.MFASecret = ""
		u.MFALast = 0
		u.RecoveryHashes = nil
		u.Version++
		d.Users[username] = u
		return nil
	})
}

// setMFAPolicy changes policy and invalidates every human credential version atomically.
func (s *Store) setMFAPolicy(expected User, factor string, required bool) error {
	return s.change(expected.Username, "mfa.policy", fmt.Sprint(required), func(d *data) error {
		u := d.Users[expected.Username]
		if u.ID != expected.ID || u.Version != expected.Version || u.MFASecret == "" || !applyFactor(&u, factor) {
			return ErrInvalid
		}
		d.Users[u.Username] = u
		d.MFARequired = required
		for name, user := range d.Users {
			user.Version++
			d.Users[name] = user
		}
		return nil
	})
}

// revokeSessions bumps the durable identity generation. It invalidates every
// browser session, opaque OIDC access token, authorization code and human-owned
// automation key, including those held by other clients, without disabling MFA.
func (s *Store) revokeSessions(expected User, factor string) error {
	return s.changeAuthorized(expected.Username, "user.credentials.revoke", expected.Username, false, func(d *data) error {
		u := d.Users[expected.Username]
		if u.ID != expected.ID || u.Version != expected.Version || !u.CanLogin() {
			return ErrInvalid
		}
		if u.MFASecret != "" {
			if !applyFactor(&u, factor) {
				return ErrInvalid
			}
		} else if d.MFARequired {
			return ErrInvalid
		}
		u.Version++
		d.Users[u.Username] = u
		return nil
	})
}
