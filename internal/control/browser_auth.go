package control

import (
	"net/http"
	"strings"

	"tunnelbun/internal/core"
	"tunnelbun/internal/identity"
)

type browserProblemView struct {
	Layout
	Heading, Message, ReturnURL, ReturnLabel string
}

// Browser forms resume a safe GET screen after login, never a mutation.
func browserDestination(r *http.Request) string {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if next := identity.BrowserReturn(r.URL.RequestURI()); next != "" {
			return next
		}
		return "/"
	}
	switch r.Pattern {
	case "POST /networks/{id}/endpoint":
		if id := r.PathValue("id"); core.ValidNetworkID(id) {
			return "/networks/" + id + "/setup"
		}
		return "/networks"
	case "POST /networks/{action}", "POST /invites", "POST /gateway":
		return "/networks"
	case "POST /nodes/{id}/revoke":
		return "/my-devices"
	case "POST /identity/{action}":
		return "/identity"
	case "POST /onboarding/invite", "POST /onboarding/revoke":
		return "/onboarding"
	case "POST /rtc-devices/{action}":
		return "/rtc"
	case "POST /quickstart-ai/watch":
		return "/quickstart-ai"
	}
	if dest := identity.BrowserReturn(r.URL.Path); dest != "" {
		return dest
	}
	return "/"
}

func (s *Server) signIn(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, identity.BrowserLoginURL(browserDestination(r), r.Method != http.MethodGet && r.Method != http.MethodHead), http.StatusSeeOther)
}

func (s *Server) browserProblem(w http.ResponseWriter, r *http.Request, heading, message, destination string) {
	l := s.layout(r, heading, "")
	l.Notice = "" // A rejected action must never display a saved-state notice.
	label := "Back to workspace"
	if destination == "" {
		destination = "/"
		if l.User != "" && !l.Admin {
			destination = "/my-devices"
		}
	} else {
		label = "Return to the page"
	}
	renderHTML(w, "browser-problem.html", browserProblemView{Layout: l, Heading: heading, Message: message, ReturnURL: destination, ReturnLabel: label}, http.StatusForbidden)
}

func (s *Server) forbidden(w http.ResponseWriter, r *http.Request) {
	s.browserProblem(w, r, "Access not permitted", "Your signed-in account does not have permission for this page or action. Return to your workspace or ask an administrator for access.", "")
}

func (s *Server) requireBrowser(w http.ResponseWriter, r *http.Request, admin bool) (identity.Session, identity.User, bool) {
	sess, u, ok := s.idp.Auth(r)
	if !ok {
		s.signIn(w, r)
		return identity.Session{}, identity.User{}, false
	}
	if admin && !u.Admin() {
		s.forbidden(w, r)
		return identity.Session{}, identity.User{}, false
	}
	return sess, u, true
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (identity.Session, bool) {
	sess, _, ok := s.requireBrowser(w, r, true)
	return sess, ok
}

func (s *Server) validBrowserForm(w http.ResponseWriter, r *http.Request, sess identity.Session) bool {
	if r.ParseForm() != nil || sess.CSRF == "" || r.PostForm.Get("csrf") != sess.CSRF {
		s.browserProblem(w, r, "Form no longer valid", "This form could not be verified. No changes were saved. Open a fresh page and try again.", browserDestination(r))
		return false
	}
	return true
}

func (s *Server) userPost(w http.ResponseWriter, r *http.Request) (identity.Session, identity.User, bool) {
	sess, u, ok := s.requireBrowser(w, r, false)
	if !ok || !s.validBrowserForm(w, r, sess) {
		return identity.Session{}, identity.User{}, false
	}
	return sess, u, true
}

// Download/export paths also serve non-browser clients. Keep their original
// status-only contract unless the user navigated from a browser.
func browserNavigation(r *http.Request) bool {
	return r.Header.Get("Sec-Fetch-Mode") == "navigate" || strings.Contains(r.Header.Get("Accept"), "text/html")
}
