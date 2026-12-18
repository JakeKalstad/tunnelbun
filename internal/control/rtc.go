package control

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"sync"
	"time"
	"tunnelbun/internal/core"
	"tunnelbun/internal/identity"
	"tunnelbun/internal/rtcice"
)

// Rooms are intentionally ephemeral. Only SDP is held on the controller; chat and media use DTLS WebRTC.
type rtcMember struct {
	User, Session string
	Version       uint64
	Seen          time.Time
}
type rtcRoom struct {
	ID, Network   string
	Created       time.Time
	A, B          rtcMember
	Offer, Answer string
}
type rtcStore struct {
	mu    sync.Mutex
	rooms map[string]*rtcRoom
}
type rtcView struct {
	Layout
	Networks                          []core.Network
	RoomID, Network, Invite, Selected string
	TURNEndpoint                      string
}

const (
	rtcLifetime      = 4 * time.Hour
	rtcWaitingIdle   = 15 * time.Minute
	rtcConnectedIdle = 2 * time.Minute
)
const rtcMissing = "Room unavailable. The link may have expired, the room may have been closed, or the controller may have restarted. Ask the creator for a new room link."
const rtcDenied = "Your account does not have access to this room's network. Ask the creator to confirm the network and an administrator to grant access. Sign in again after your membership changes."

func (s *Server) rtcRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /rtc", s.rtcHome)
	m.HandleFunc("POST /rtc", s.rtcCreate)
	m.HandleFunc("GET /rtc/{id}", s.rtcPage)
	m.HandleFunc("POST /rtc/{id}/signal", s.rtcSignal)
	m.HandleFunc("GET /rtc-client.js", func(w http.ResponseWriter, r *http.Request) {
		b, _ := assets.ReadFile("web/rtc-client.js")
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Write(b)
	})
}
func (s *Server) rtcHome(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.idp.Auth(r)
	if !ok {
		http.Redirect(w, r, "/login?request=tunnelbun-rtc", 303)
		return
	}
	v := rtcView{Layout: s.layout(r, "Private communications", "rtc"), TURNEndpoint: s.turnEndpoint()}
	for _, n := range s.store.Snapshot().Networks {
		if allowed(u, n.ID) {
			v.Networks = append(v.Networks, n)
			if r.URL.Query().Get("network") == n.ID {
				v.Selected = n.ID
			}
		}
	}
	if r.URL.Query().Get("network") != "" && v.Selected == "" {
		fail(w, 404)
		return
	}
	renderHTML(w, "rtc.html", v, 200)
}
func (s *Server) rtcMemberValid(m rtcMember, network string) bool {
	if m.User == "" {
		return true
	}
	u, ok := s.idp.Store.User(m.User)
	return ok && u.Version == m.Version && allowed(u, network)
}
func (s *Server) rtcPrune(now time.Time) {
	for id, v := range s.rtc.rooms {
		idle := rtcWaitingIdle
		if !v.A.Seen.IsZero() && !v.B.Seen.IsZero() {
			idle = rtcConnectedIdle
		}
		if now.Sub(v.Created) > rtcLifetime || (!v.A.Seen.IsZero() && now.Sub(v.A.Seen) > idle) || (!v.B.Seen.IsZero() && now.Sub(v.B.Seen) > idle) {
			delete(s.rtc.rooms, id)
		}
	}
}
func rtcIdentity(sess identity.Session) rtcMember {
	return rtcMember{User: sess.Username, Session: core.Hash(sess.CSRF), Version: sess.Version}
}
func (s *Server) rtcCreate(w http.ResponseWriter, r *http.Request) {
	sess, u, ok := s.idp.Auth(r)
	if !ok || r.ParseForm() != nil || r.PostForm.Get("csrf") != sess.CSRF {
		fail(w, 403)
		return
	}
	n := r.PostForm.Get("network")
	if !s.networkExists(n) || !allowed(u, n) {
		fail(w, 403)
		return
	}
	id, e := core.Secret()
	if e != nil {
		fail(w, 500)
		return
	}
	s.rtc.mu.Lock()
	defer s.rtc.mu.Unlock()
	s.rtcPrune(time.Now())
	count := 0
	for _, v := range s.rtc.rooms {
		if v.A.User == u.Username {
			count++
		}
	}
	if len(s.rtc.rooms) >= 256 || count >= 8 {
		http.Error(w, "Too many rooms; leave an existing room or retry after expiry.", 429)
		return
	}
	if s.rtc.rooms == nil {
		s.rtc.rooms = map[string]*rtcRoom{}
	}
	s.rtc.rooms[id] = &rtcRoom{ID: id, Network: n, Created: time.Now(), A: rtcIdentity(sess)}
	http.Redirect(w, r, "/rtc/"+id, 303)
}
func (s *Server) rtcProblem(w http.ResponseWriter, r *http.Request, message string, status int) {
	l := s.layout(r, "Room unavailable", "rtc")
	l.Error = message
	renderHTML(w, "rtc-error.html", l, status)
}
func (s *Server) rtcPage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil || len(raw) != 32 || len(id) != 43 {
		s.rtcProblem(w, r, "Invalid room link. Ask the creator to share the complete link again.", 404)
		return
	}
	_, u, ok := s.idp.Auth(r)
	if !ok {
		http.Redirect(w, r, "/login?request="+url.QueryEscape("tunnelbun-rtc:"+id), 303)
		return
	}
	s.rtc.mu.Lock()
	s.rtcPrune(time.Now())
	v := s.rtc.rooms[r.PathValue("id")]
	n := ""
	if v != nil {
		n = v.Network
	}
	s.rtc.mu.Unlock()
	if n == "" || !s.networkExists(n) {
		s.rtcProblem(w, r, rtcMissing, 404)
		return
	}
	if !allowed(u, n) {
		s.rtcProblem(w, r, rtcDenied, 403)
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; media-src 'self' blob:; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("Permissions-Policy", "camera=(self), microphone=(self)")
	renderHTML(w, "rtc.html", rtcView{Layout: s.layout(r, "Private room", "rtc"), RoomID: id, Network: n, Invite: s.idp.Issuer + "/rtc/" + id, TURNEndpoint: s.turnEndpoint()}, 200)
}

type rtcInput struct{ CSRF, Action, SDP string }
type rtcOutput struct {
	Role, Peer, Offer, Answer string
	ICEServers                []rtcice.Server `json:",omitempty"`
}

func (s *Server) turnEndpoint() string {
	if s.settings.TURN == nil {
		return ""
	}
	return s.settings.TURN.Endpoint()
}

func (s *Server) rtcSignal(w http.ResponseWriter, r *http.Request) {
	sess, u, ok := s.idp.Auth(r)
	var in rtcInput
	if !ok {
		http.Error(w, "Your sign-in session is missing or expired. Sign in again and reopen this room.", 401)
		return
	}
	if !decode(r, &in) {
		http.Error(w, "Invalid signaling request. Reload this room and try again.", 400)
		return
	}
	if in.CSRF != sess.CSRF {
		http.Error(w, "This room page belongs to an older sign-in session. Reload the page before joining.", 403)
		return
	}
	if len(in.SDP) > 120000 {
		fail(w, 400)
		return
	}
	now := time.Now()
	s.rtc.mu.Lock()
	defer s.rtc.mu.Unlock()
	s.rtcPrune(now)
	room := s.rtc.rooms[r.PathValue("id")]
	if room == nil || !s.networkExists(room.Network) {
		http.Error(w, rtcMissing, 404)
		return
	}
	if !allowed(u, room.Network) {
		http.Error(w, rtcDenied, 403)
		return
	}
	if !s.rtcMemberValid(room.A, room.Network) || !s.rtcMemberValid(room.B, room.Network) {
		delete(s.rtc.rooms, room.ID)
		http.Error(w, "Room closed because a participant’s account or network access changed. Create a new room.", 410)
		return
	}
	me := rtcIdentity(sess)
	role := ""
	var member *rtcMember
	var peer rtcMember
	if room.A.Session == me.Session {
		role = "caller"
		member = &room.A
		peer = room.B
	} else if room.B.Session == me.Session {
		role = "callee"
		member = &room.B
		peer = room.A
	} else if room.B.User == "" && in.Action == "join" {
		room.B = me
		role = "callee"
		member = &room.B
		peer = room.A
	} else {
		http.Error(w, "Room already has two browser sessions. Ask the creator for a new room link.", 409)
		return
	}
	if in.Action != "join" && member.Seen.IsZero() {
		fail(w, 409)
		return
	}
	switch in.Action {
	case "join":
		if !member.Seen.IsZero() && (room.Offer != "" || room.Answer != "") {
			http.Error(w, "This browser session has already negotiated a connection. Create a new room to reconnect.", 409)
			return
		}
	case "poll":
	case "offer":
		if role != "caller" || peer.Seen.IsZero() || room.Offer != "" || in.SDP == "" {
			fail(w, 409)
			return
		}
		room.Offer = in.SDP
	case "answer":
		if role != "callee" || room.Offer == "" || room.Answer != "" || in.SDP == "" {
			fail(w, 409)
			return
		}
		room.Answer = in.SDP
	case "leave":
		delete(s.rtc.rooms, room.ID)
		writeJSON(w, rtcOutput{})
		return
	default:
		fail(w, 400)
		return
	}
	member.Seen = now
	out := rtcOutput{Role: role}
	if in.Action == "join" && s.settings.TURN != nil {
		out.ICEServers = s.settings.TURN.Servers(core.Hash(room.ID+":"+member.Session), room.Created.Add(rtcLifetime))
	}
	if !peer.Seen.IsZero() {
		out.Peer = peer.User
	}
	if role == "caller" {
		out.Answer = room.Answer
	} else {
		out.Offer = room.Offer
	}
	writeJSON(w, out)
}
