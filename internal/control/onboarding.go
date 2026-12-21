package control

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"time"

	"tunnelbun/internal/core"
	"tunnelbun/internal/identity"
)

type onboardingView struct {
	Layout
	Networks                                                              []core.Network
	Invitations                                                           []identity.Invitation
	Selected, Link, Kind, Recipient, Username, NetworkLabel, InvitationID string
	QR                                                                    template.URL
	QRAvailable, Valid                                                    bool
	Issuer                                                                string
	Loopback                                                              bool
}

func (s *Server) onboardingRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /onboarding", s.onboarding)
	m.HandleFunc("POST /onboarding/invite", s.createOnboarding)
	m.HandleFunc("POST /onboarding/revoke", s.revokeOnboarding)
	m.HandleFunc("GET /join/{token}", s.captureInvitation)
	m.HandleFunc("GET /join", s.joinPage)
	m.HandleFunc("POST /join", s.acceptInvitation)
}
func qrImage(ctx context.Context, value string) (template.URL, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "qrencode", "-t", "PNG", "-o", "-", "-s", "5")
	cmd.Stdin = strings.NewReader(value)
	var b bytes.Buffer
	cmd.Stdout = &b
	if err := cmd.Run(); err != nil {
		return "", err
	}
	if b.Len() < 8 || b.Len() > 1024*1024 || !bytes.Equal(b.Bytes()[:8], []byte("\x89PNG\r\n\x1a\n")) {
		return "", errors.New("invalid QR output")
	}
	return template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(b.Bytes())), nil
}
func showQR(w http.ResponseWriter, r *http.Request, v *onboardingView) {
	if v.Link == "" || !v.QRAvailable {
		return
	}
	qr, e := qrImage(r.Context(), v.Link)
	if e != nil {
		v.QRAvailable = false
		return
	}
	v.QR = qr
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
}
func (s *Server) onboardingView(r *http.Request, u identity.User) onboardingView {
	v := onboardingView{Layout: s.layout(r, "Onboarding", "onboarding"), Selected: r.URL.Query().Get("network"), Issuer: s.idp.Issuer}
	origin, _ := url.Parse(s.idp.Issuer)
	v.Loopback = origin.Hostname() == "localhost" || origin.Hostname() == "127.0.0.1" || origin.Hostname() == "::1"
	_, e := exec.LookPath("qrencode")
	v.QRAvailable = e == nil
	for _, n := range s.store.Snapshot().Networks {
		if allowed(u, n.ID) {
			v.Networks = append(v.Networks, n)
		}
	}
	if u.Admin() {
		v.Invitations = s.idp.Store.Invitations()
	}
	return v
}
func (s *Server) onboarding(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.idp.Auth(r)
	if !ok {
		s.signIn(w, r)
		return
	}
	v := s.onboardingView(r, u)
	if v.Selected != "" && s.networkExists(v.Selected) && allowed(u, v.Selected) {
		v.Link = s.idp.Issuer + "/connect?network=" + url.QueryEscape(v.Selected)
		v.Kind = "Device setup link"
		showQR(w, r, &v)
	}
	renderHTML(w, "onboarding.html", v, 200)
}
func (s *Server) createOnboarding(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.post(w, r)
	if !ok {
		return
	}
	u, _ := s.idp.Store.User(sess.Username)
	net := r.PostForm.Get("network")
	recipient := strings.TrimSpace(r.PostForm.Get("recipient"))
	var ttl time.Duration
	switch r.PostForm.Get("ttl") {
	case "1h":
		ttl = time.Hour
	case "24h":
		ttl = 24 * time.Hour
	case "7d":
		ttl = 7 * 24 * time.Hour
	default:
		fail(w, 400)
		return
	}
	s.onboardMu.Lock()
	if !s.networkExists(net) {
		s.onboardMu.Unlock()
		fail(w, 404)
		return
	}
	raw, e := s.idp.Store.CreateInvitation(sess.Username, net, recipient, ttl)
	s.onboardMu.Unlock()
	v := s.onboardingView(r, u)
	v.Selected = net
	v.Recipient = recipient
	if e != nil {
		v.Error = "Could not create invitation. Check the recipient or invitation limit."
		renderHTML(w, "onboarding.html", v, 400)
		return
	}
	v.Link = s.idp.Issuer + "/join/" + raw
	v.Kind = "Single-use access invitation"
	v.Notice = "Invitation created. Copy the link or scan its QR code now; it will not be shown again."
	showQR(w, r, &v)
	renderHTML(w, "onboarding.html", v, 200)
}
func (s *Server) revokeOnboarding(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.post(w, r)
	if !ok {
		return
	}
	if e := s.idp.Store.RevokeInvitation(sess.Username, r.PostForm.Get("id")); e != nil {
		fail(w, 409)
		return
	}
	http.Redirect(w, r, "/onboarding", 303)
}
func (s *Server) joinCookie(w http.ResponseWriter, name, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/join", HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteLaxMode, MaxAge: age})
}
func (s *Server) captureInvitation(w http.ResponseWriter, r *http.Request) {
	raw := r.PathValue("token")
	v, ok := s.idp.Store.Invitation(raw)
	if !ok || !s.networkExists(v.Network) {
		s.joinCookie(w, "tunnelbun_invite", "", -1)
		http.Redirect(w, r, "/join", 303)
		return
	}
	s.joinCookie(w, "tunnelbun_invite", raw, 1800)
	http.Redirect(w, r, "/join", 303)
}
func (s *Server) pendingInvitation(r *http.Request) (string, identity.Invitation, bool) {
	c, e := r.Cookie("tunnelbun_invite")
	if e != nil {
		return "", identity.Invitation{}, false
	}
	v, ok := s.idp.Store.Invitation(c.Value)
	return c.Value, v, ok && s.networkExists(v.Network)
}
func (s *Server) joinView(w http.ResponseWriter, r *http.Request, msg string, status int) {
	_, invite, ok := s.pendingInvitation(r)
	v := onboardingView{Layout: s.layout(r, "Join Tunnelbun", "join"), Valid: ok, Recipient: invite.Recipient}
	v.Error = msg
	if ok {
		v.InvitationID = invite.ID
		v.NetworkLabel = invite.Network
		for _, n := range s.store.Snapshot().Networks {
			if n.ID == invite.Network {
				v.NetworkLabel = n.Label()
			}
		}
		if v.User == "" {
			csrf, e := core.Secret()
			if e != nil {
				fail(w, 500)
				return
			}
			s.joinCookie(w, "tunnelbun_join_csrf", csrf, 600)
			v.CSRF = csrf
		}
	}
	renderHTML(w, "join.html", v, status)
}
func (s *Server) joinPage(w http.ResponseWriter, r *http.Request) { s.joinView(w, r, "", 200) }
func (s *Server) acceptInvitation(w http.ResponseWriter, r *http.Request) {
	if r.ParseForm() != nil {
		fail(w, 400)
		return
	}
	raw, invite, valid := s.pendingInvitation(r)
	if !valid {
		s.joinView(w, r, "This invitation is no longer available.", 410)
		return
	}
	if r.PostForm.Get("invitation_id") != invite.ID {
		s.browserProblem(w, r, "Invitation form no longer valid", "Reopen the current invitation and try again. No changes were saved.", "/join")
		return
	}
	sess, u, logged := s.idp.Auth(r)
	csrf := r.PostForm.Get("csrf")
	username := r.PostForm.Get("username")
	if logged {
		if csrf == "" || subtle.ConstantTimeCompare([]byte(csrf), []byte(sess.CSRF)) != 1 {
			s.browserProblem(w, r, "Invitation form no longer valid", "Open a fresh invitation page and try again. No changes were saved.", "/join")
			return
		}
		username = u.Username
	} else {
		c, e := r.Cookie("tunnelbun_join_csrf")
		if e != nil || len(csrf) != 43 || subtle.ConstantTimeCompare([]byte(csrf), []byte(c.Value)) != 1 {
			if _, err := r.Cookie("tunnelbun_session"); err == nil {
				s.signIn(w, r)
			} else {
				s.browserProblem(w, r, "Invitation form no longer valid", "Reopen the invitation and try again. No changes were saved.", "/join")
			}
			return
		}
		if r.PostForm.Get("password") != r.PostForm.Get("confirm_password") {
			s.joinView(w, r, "Passwords do not match.", 400)
			return
		}
		// Registration requires a valid high-entropy invitation; bound concurrent password hashing.
		select {
		case s.signupSlots <- struct{}{}:
			defer func() { <-s.signupSlots }()
		default:
			fail(w, 429)
			return
		}
	}
	// Serialize against network deletion and automation permission checks.
	s.accessMu.Lock()
	defer s.accessMu.Unlock()
	// Registry transaction also rechecks the live invitation and actor.
	s.onboardMu.Lock()
	if !s.networkExists(invite.Network) {
		s.onboardMu.Unlock()
		s.joinView(w, r, "This network is no longer available.", 410)
		return
	}
	result, e := s.idp.Store.RedeemInvitation(raw, username, r.PostForm.Get("name"), r.PostForm.Get("password"), logged, sess.Version)
	s.onboardMu.Unlock()
	if e != nil {
		msg := "Could not accept invitation. Check the username and invitation, or sign in to your existing account."
		if errors.Is(e, identity.ErrInvalid) {
			msg = "Choose a valid username and a password of at least 12 bytes."
		}
		s.joinView(w, r, msg, 400)
		return
	}
	s.joinCookie(w, "tunnelbun_invite", "", -1)
	s.joinCookie(w, "tunnelbun_join_csrf", "", -1)
	next := "/connect?network=" + url.QueryEscape(invite.Network)
	var sessionOK bool
	if logged {
		sessionOK = s.idp.ContinueSession(w, r, result, sess)
	} else {
		sessionOK = s.idp.StartSession(w, r, result)
	}
	if !sessionOK {
		next = "/login?request=" + url.QueryEscape("tunnelbun-connect:"+invite.Network)
	}
	http.Redirect(w, r, next, 303)
}
