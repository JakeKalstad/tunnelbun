package control

import (
	"bytes"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"tunnelbun/internal/core"
	"tunnelbun/internal/identity"
)

type Layout struct {
	Title, Section, User, CSRF, Notice, Error string
	Admin                                     bool
}
type peerDisplay struct{ Label, Detail, LastHandshake, RX, TX, Tone string }

func byteSize(n uint64) string {
	if n < 1024 {
		return strconv.FormatUint(n, 10) + " B"
	}
	v := float64(n)
	for _, unit := range []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"} {
		v /= 1024
		if v < 1024 || unit == "EiB" {
			return strconv.FormatFloat(v, 'f', 1, 64) + " " + unit
		}
	}
	return ""
}

type Pager struct {
	Number, Total int
	Prev, Next    string
}

func paginate(r *http.Request, count, size int) (int, int, Pager) {
	total := max(1, (count+size-1)/size)
	n, _ := strconv.Atoi(r.URL.Query().Get("page"))
	n = max(1, min(n, total))
	p := Pager{Number: n, Total: total}
	link := func(i int) string {
		q := r.URL.Query()
		q.Set("page", strconv.Itoa(i))
		return r.URL.Path + "?" + q.Encode()
	}
	if n > 1 {
		p.Prev = link(n - 1)
	}
	if n < total {
		p.Next = link(n + 1)
	}
	return min(count, (n-1)*size), min(count, n*size), p
}
func matches(q string, fields ...string) bool {
	return strings.Contains(strings.ToLower(strings.Join(fields, " ")), strings.ToLower(strings.TrimSpace(q)))
}
func (s *Server) layout(r *http.Request, title, section string) Layout {
	sess, u, ok := s.idp.Auth(r)
	l := Layout{Title: title, Section: section}
	if ok {
		l.User = u.Username
		l.CSRF = sess.CSRF
		l.Admin = u.Admin()
	}
	switch r.URL.Query().Get("saved") {
	case "network":
		l.Notice = "Network changes saved."
	case "gateway":
		l.Notice = "Gateway settings saved. Verify forwarding and refresh existing static configurations."
	case "dns":
		l.Notice = "DNS rules saved. They apply after the gateway refresh."
	case "revoke":
		l.Notice = "Device revoked. Managed peers remove access on their next successful sync."
	case "identity":
		l.Notice = "Identity changes saved."
	}
	return l
}
func renderHTML(w http.ResponseWriter, name string, v any, status int) bool {
	var b bytes.Buffer
	if err := templates.ExecuteTemplate(&b, name, v); err != nil {
		log.Printf("template %s: %v", name, err)
		fail(w, 500)
		return false
	}
	if bytes.Contains(b.Bytes(), []byte(`class="copy-command"`)) {
		policy := w.Header().Get("Content-Security-Policy")
		if policy != "" && !strings.Contains(policy, "script-src") {
			w.Header().Set("Content-Security-Policy", policy+"; script-src 'self'")
		}
		b = *bytes.NewBuffer(bytes.Replace(b.Bytes(), []byte("</body>"), []byte(`<script src="/copy-command.js" defer></script></body>`), 1))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, e := b.WriteTo(w)
	return e == nil
}
func (s *Server) makePage(r *http.Request, section string) page {
	l := s.layout(r, "Tunnelbun", section)
	v := page{Layout: l, Issuer: s.idp.Issuer, Counts: map[string]int{}, PeerDetails: map[string]peerDisplay{}}
	if !l.Admin && section != "my-devices" {
		return v
	}
	v.Data = s.store.Snapshot()
	if !l.Admin {
		_, u, _ := s.idp.Auth(r)
		var visible []core.Network
		for _, n := range v.Data.Networks {
			if allowed(u, n.ID) {
				visible = append(visible, n)
			}
		}
		v.Data.Networks = visible
	}
	sort.Slice(v.Data.Networks, func(i, j int) bool { return v.Data.Networks[i].Label() < v.Data.Networks[j].Label() })
	v.ShowCreate = r.URL.Query().Get("create") == "1"
	v.Query = r.URL.Query().Get("q")
	v.FilterNetwork = r.URL.Query().Get("network")
	v.FilterState = r.URL.Query().Get("state")
	for _, n := range v.Data.Nodes {
		if section == "my-devices" && n.Owner != l.User {
			continue
		}
		if !n.Revoked {
			v.Active++
			v.Counts[n.Network]++
			if recent(n) {
				v.Recent++
			}
		}
		if !matches(v.Query, n.Name, n.IP, n.Owner, n.Endpoint, n.Network) || v.FilterNetwork != "" && v.FilterNetwork != n.Network {
			continue
		}
		switch v.FilterState {
		case "active":
			if n.Revoked {
				continue
			}
		case "revoked":
			if !n.Revoked {
				continue
			}
		case "recent":
			if n.Revoked || !recent(n) {
				continue
			}
		}
		v.Rows = append(v.Rows, n)
	}
	sort.Slice(v.Rows, func(i, j int) bool {
		a, b := v.Rows[i], v.Rows[j]
		if a.Name == b.Name {
			return a.ID < b.ID
		}
		return a.Name < b.Name
	})
	v.Matches = len(v.Rows)
	a, b, p := paginate(r, len(v.Rows), 25)
	v.Rows = v.Rows[a:b]
	v.Pagination = p
	if section == "my-devices" || section == "devices" {
		for _, n := range v.Rows {
			p := peerDisplay{Label: "Not verified", Tone: "neutral", Detail: "No fresh gateway handshake report"}
			if n.Revoked {
				p = peerDisplay{Label: "Revoked", Tone: "danger", Detail: "Access removed"}
				v.PeerDetails[n.ID] = p
				continue
			}
			g := v.Data.Gateways[n.Network]
			h := s.store.Health(g.NodeID)
			if g.NodeID == "" {
				p.Detail = "Direct mesh; gateway telemetry unavailable"
			} else if n.ID == g.NodeID {
				p.Detail = "No fresh agent report"
				if !h.Observed.IsZero() {
					if h.Tunnel && h.Error == "" {
						p.Label = "Tunnel up"
						p.Tone = "good"
						p.Detail = "Gateway tunnel up"
					} else {
						p.Label = "Degraded"
						p.Tone = "warn"
						p.Detail = h.Error
						if p.Detail == "" {
							p.Detail = "Tunnel not ready"
						}
					}
				}
			} else if !h.Observed.IsZero() {
				p.Detail = "Peer absent from latest gateway report"
				for _, peer := range h.Peers {
					if peer.ID != n.ID {
						continue
					}
					p.Label = "Awaiting handshake"
					p.Detail = "No handshake observed"
					p.Tone = "warn"
					p.RX = byteSize(peer.RX)
					p.TX = byteSize(peer.TX)
					if peer.Latest > 0 {
						p.LastHandshake = time.Unix(peer.Latest, 0).UTC().Format("2006-01-02 15:04:05 UTC")
						p.Label = "Idle / stale"
						p.Detail = "Previous handshake"
						if time.Since(time.Unix(peer.Latest, 0)) < 3*time.Minute {
							p.Label = "Recent handshake"
							p.Tone = "good"
							p.Detail = "Peer handshake observed"
						}
					}
					break
				}
			}
			v.PeerDetails[n.ID] = p
		}
	}
	if section == "my-devices" && !l.Admin {
		allowedN := map[string]bool{}
		u, _ := s.idp.Store.User(l.User)
		for _, n := range v.Data.Nodes {
			if n.Owner == l.User {
				allowedN[n.Network] = true
			}
		}
		var ns []core.Network
		for _, n := range v.Data.Networks {
			if allowedN[n.ID] || allowed(u, n.ID) {
				ns = append(ns, n)
			}
		}
		v.Data = core.Data{Networks: ns}
	}
	if section == "audit" {
		for i := len(v.Data.Audit) - 1; i >= 0; i-- {
			e := v.Data.Audit[i]
			if matches(v.Query, e.Actor, e.Action, e.Target) {
				v.Events = append(v.Events, e)
			}
		}
		a, b, p := paginate(r, len(v.Events), 50)
		v.Events = v.Events[a:b]
		v.Pagination = p
	}
	return v
}
func recent(n core.Node) bool {
	return !n.Static && !n.LastSeen.IsZero() && time.Since(n.LastSeen) < 2*time.Minute
}
func (s *Server) adminPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	section := strings.TrimPrefix(r.URL.Path, "/")
	if r.PathValue("id") != "" {
		section = "network"
	}
	v := s.makePage(r, section)
	switch section {
	case "networks":
		v.Title = "Networks"
	case "network":
		for _, n := range v.Data.Networks {
			if n.ID == r.PathValue("id") {
				v.Network = n
				break
			}
		}
		if v.Network.ID == "" {
			fail(w, 404)
			return
		}
		v.Title = v.Network.Label()
	case "devices":
		v.Title = "Devices"
		v.ComputeByDevice = map[string][]appConnector{}
		for _, c := range s.computeView(r).Connectors {
			if c.HostName != "" {
				v.ComputeByDevice[c.MeshNode] = append(v.ComputeByDevice[c.MeshNode], c)
			}
		}
	case "audit":
		v.Title = "Activity log"
	}
	renderHTML(w, "index.html", v, 200)
}
func (s *Server) myDevices(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.idp.Auth(r); !ok {
		s.signIn(w, r)
		return
	}
	v := s.makePage(r, "my-devices")
	v.Title = "My devices"
	renderHTML(w, "index.html", v, 200)
}
func networkURL(id string) string { return "/networks/" + url.PathEscape(id) }
func (s *Server) networkResult(w http.ResponseWriter, r *http.Request, id, msg string, status int) {
	v := s.makePage(r, "network")
	for _, n := range v.Data.Networks {
		if n.ID == id {
			v.Network = n
			break
		}
	}
	if v.Network.ID == "" {
		v.Section = "networks"
		v.Title = "Networks"
	} else {
		v.Title = v.Network.Label()
	}
	v.Error = msg
	renderHTML(w, "index.html", v, status)
}
func identityTab(action string) string {
	switch {
	case strings.HasPrefix(action, "group-"):
		return "groups"
	case strings.HasPrefix(action, "client-"):
		return "clients"
	case strings.HasPrefix(action, "ldap-"):
		return "ldap"
	default:
		return "users"
	}
}
func (s *Server) identityView(r *http.Request, tab string) identityPage {
	switch tab {
	case "users", "groups", "clients", "ldap", "audit":
	default:
		tab = "users"
	}
	v := identityPage{Layout: s.layout(r, "Identity & access", "identity"), Issuer: s.idp.Issuer, Tab: tab, Data: s.idp.Store.Snapshot(), Query: r.URL.Query().Get("q"), GroupDraft: r.URL.Query().Get("group")}
	switch tab {
	case "users":
		var users []identity.UserView
		for _, u := range v.Data.Users {
			if matches(v.Query, u.Username, u.Name, u.Email) {
				users = append(users, u)
			}
		}
		a, b, p := paginate(r, len(users), 20)
		v.Data.Users = users[a:b]
		v.Pagination = p
	case "audit":
		for i, j := 0, len(v.Data.Audit)-1; i < j; i, j = i+1, j-1 {
			v.Data.Audit[i], v.Data.Audit[j] = v.Data.Audit[j], v.Data.Audit[i]
		}
		a, b, p := paginate(r, len(v.Data.Audit), 50)
		v.Data.Audit = v.Data.Audit[a:b]
		v.Pagination = p
	}
	return v
}
