package control

import (
	"errors"
	"fmt"
	"log"
	"tunnelbun/internal/identity"
	"net/http"
	"strings"
)

type identityPage struct {
	Layout
	Message, Secret, Issuer, Tab, Query, GroupDraft string
	Data                                            identity.Snapshot
	Pagination                                      Pager
}

func (s *Server) identityRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /identity", s.identityDashboard)
	m.HandleFunc("POST /identity/{action}", s.identityAction)
}
func (s *Server) identityRender(w http.ResponseWriter, r *http.Request, msg, secret string, status int) {
	v := s.identityView(r, identityTab(r.PathValue("action")))
	v.Message = msg
	v.Secret = secret
	renderHTML(w, "identity.html", v, status)
}
func (s *Server) identityDashboard(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.auth(r); !ok {
		fail(w, 403)
		return
	}
	renderHTML(w, "identity.html", s.identityView(r, r.URL.Query().Get("tab")), 200)
}
func (s *Server) identityAction(w http.ResponseWriter, r *http.Request) {
	s.accessMu.Lock()
	defer s.accessMu.Unlock()
	v, ok := s.post(w, r)
	if !ok {
		return
	}
	f := r.PostForm
	st := s.idp.Store
	var e error
	secret := ""
	ldapSearchFailed := false
	msg := "Saved."
	switch r.PathValue("action") {
	case "user-create":
		e = st.AddUser(v.Username, f.Get("username"), f.Get("name"), f.Get("email"), f.Get("password"))
	case "user-update":
		e = s.changeIdentityAccess(func(st *identity.Store) error {
			return st.EditUser(v.Username, f.Get("username"), f.Get("name"), f.Get("email"), f.Get("password"), f["groups"], f.Get("disabled") == "1")
		})
	case "group-create":
		name := strings.ToLower(strings.TrimSpace(f.Get("name")))
		if strings.HasPrefix(name, "tunnelbun-") && s.store.NetworkRetired(strings.TrimPrefix(name, "tunnelbun-")) {
			e = identity.ErrInvalid
		} else {
			e = st.AddGroup(v.Username, name, f.Get("description"))
		}
	case "group-delete":
		e = s.changeIdentityAccess(func(st *identity.Store) error { return st.DeleteGroup(v.Username, f.Get("name")) })
	case "client-create":
		secret, e = st.AddClient(v.Username, f.Get("id"), f.Get("name"), f.Get("redirect"), f.Get("public") == "1")
	case "client-delete":
		e = st.DeleteClient(v.Username, f.Get("id"))
	case "ldap-test", "ldap-import":
		c := identity.LDAPConfig{URL: f.Get("url"), BindDN: f.Get("bind_dn"), Password: f.Get("bind_password"), BaseDN: f.Get("base_dn"), Filter: f.Get("filter"), UsernameAttribute: f.Get("attribute")}
		var rows []identity.LDAPEntry
		rows, e = identity.SearchLDAP(r.Context(), c)
		ldapSearchFailed = e != nil
		if e == nil && r.PathValue("action") == "ldap-test" {
			msg = fmt.Sprintf("LDAP connection successful: %d eligible entries found. No accounts changed.", len(rows))
		} else if e == nil {
			e = s.changeIdentityAccess(func(st *identity.Store) error { _, err := st.ImportLDAP(v.Username, c.URL, rows); return err })
			msg = "LDAP users and direct memberOf groups imported. Set local passwords to enable login."
		}
	default:
		fail(w, 404)
		return
	}
	if e != nil {
		switch {
		case errors.Is(e, identity.ErrInvalid), errors.Is(e, identity.ErrConflict):
			msg = e.Error()
		default:
			if ldapSearchFailed {
				msg = "LDAP search failed; check the connection settings and credentials."
			} else {
				msg = "Operation failed"
				log.Print("identity operation failed")
			}
		}
		status := 400
		if !errors.Is(e, identity.ErrInvalid) && !errors.Is(e, identity.ErrConflict) && !ldapSearchFailed {
			status = 500
		}
		s.identityRender(w, r, msg, "", status)
		return
	}

	if _, stillAdmin := s.auth(r); !stillAdmin {
		s.idp.Logout(w, r)
		http.Redirect(w, r, "/login", 303)
		return
	}
	if secret != "" {
		s.identityRender(w, r, msg, secret, 200)
		return
	}
	if strings.HasPrefix(r.PathValue("action"), "ldap-") {
		s.identityRender(w, r, msg, "", 200)
		return
	}
	http.Redirect(w, r, "/identity?tab="+identityTab(r.PathValue("action"))+"&saved=identity", 303)
}
