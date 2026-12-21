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
	ID, Network, Mode                       string
	SourceDevice, TargetDevice, TargetOwner string
	Created                                 time.Time
	A, B                                    rtcMember
	Offer, Answer                           string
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
	Device, Mode, PeerName            string
	MyDevices, Directory              []rtcDevice
	Messages                          []core.InboxMessage
	Invitations                       []rtcInvitation
	InboxEnabled, PushEnabled         bool
	PushKey                           string
	Contact                           rtcDevice
	Person                            string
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
	m.HandleFunc("POST /rtc-devices/{action}", s.rtcDeviceForm)
	m.HandleFunc("GET /api/v1/nodes/{id}/inbox", s.nodeInbox)
	m.HandleFunc("POST /api/v1/nodes/{id}/inbox", s.nodeInbox)
	m.HandleFunc("GET /rtc-directory.js", func(w http.ResponseWriter, r *http.Request) {
		b, _ := assets.ReadFile("web/rtc-directory.js")
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Write(b)
	})
	m.HandleFunc("GET /rtc/{id}", s.rtcPage)
	m.HandleFunc("POST /rtc/{id}/signal", s.rtcSignal)
	m.HandleFunc("GET /rtc-client.js", func(w http.ResponseWriter, r *http.Request) {
		b, _ := assets.ReadFile("web/rtc-client.js")
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Write(b)
	})
}
func (s *Server) rtcHome(w http.ResponseWriter, r *http.Request) {
	s.accessMu.RLock()
	defer s.accessMu.RUnlock()
	_, u, ok := s.idp.Auth(r)
	if !ok {
		s.signIn(w, r)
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
	// Administrative shortcuts are never a non-admin lookup endpoint.
	if contact, person := r.URL.Query().Get("contact"), r.URL.Query().Get("person"); contact != "" || person != "" {
		if !u.Admin() || (contact != "" && person != "") {
			s.forbidden(w, r)
			return
		}
		if contact != "" {
			n := s.store.Snapshot().Nodes[contact]
			if n.ID == "" || !s.rtcDeviceAvailable(n) {
				fail(w, 404)
				return
			}
			v.Contact = rtcDevice{ID: n.ID, Name: n.Name, Network: n.Network, Owner: n.Owner}
			v.Selected = n.Network
		} else {
			target, ok := s.idp.Store.User(person)
			if !ok || !target.CanLogin() {
				fail(w, 404)
				return
			}
			v.Person = target.Username
		}
	}
	if err := s.rtcDeviceDirectory(&v, r, u); err != nil {
		if err == core.ErrDenied {
			s.forbidden(w, r)
		} else {
			fail(w, 503)
		}
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; manifest-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	if v.Device != "" {
		if r.URL.Query().Get("sent") == "1" {
			v.Notice = "Message queued for the recipient."
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; worker-src 'self'; manifest-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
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
		if (v.A.Seen.IsZero() && now.Sub(v.Created) > rtcWaitingIdle) || now.Sub(v.Created) > rtcLifetime || (!v.A.Seen.IsZero() && now.Sub(v.A.Seen) > idle) || (!v.B.Seen.IsZero() && now.Sub(v.B.Seen) > idle) {
			delete(s.rtc.rooms, id)
		}
	}
}
func rtcIdentity(sess identity.Session) rtcMember {
	return rtcMember{User: sess.Username, Session: core.Hash(sess.CSRF), Version: sess.Version}
}
func (s *Server) rtcCreate(w http.ResponseWriter, r *http.Request) {
	s.accessMu.RLock()
	defer s.accessMu.RUnlock()
	sess, u, ok := s.userPost(w, r)
	if !ok {
		return
	}
	n := r.PostForm.Get("network")
	if !s.networkExists(n) || !allowed(u, n) {
		s.forbidden(w, r)
		return
	}
	var source, target, owner string
	mode := r.PostForm.Get("mode")
	if mode == "" {
		mode = "chat"
	}
	if mode != "chat" && mode != "voice" && mode != "video" {
		fail(w, 400)
		return
	}
	if r.PostForm.Get("target") != "" || r.PostForm.Get("recipient") != "" || r.PostForm.Get("recipient_device") != "" || r.PostForm.Get("device") != "" {
		if !s.allowRateRequest("rtc:"+u.Username, 30) {
			w.Header().Set("Retry-After", "60")
			fail(w, 429)
			return
		}
		d := s.store.Snapshot()
		me, ok := ownedRTCDevice(d, u, r.PostForm.Get("device"))
		if !ok || me.Network != n {
			s.forbidden(w, r)
			return
		}
		to, exists := s.rtcRecipient(d, u, me, r.PostForm)
		if !exists {
			s.rtcRecipientUnavailable(w, r)
			return
		}
		source, target, owner = me.ID, to.ID, to.Owner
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
	s.rtc.rooms[id] = &rtcRoom{ID: id, Network: n, Created: time.Now(), A: rtcIdentity(sess), SourceDevice: source, TargetDevice: target, TargetOwner: owner, Mode: mode}
	if target != "" {
		s.queuePush(target)
	}
	http.Redirect(w, r, "/rtc/"+id, 303)
}
func (s *Server) rtcProblem(w http.ResponseWriter, r *http.Request, message string, status int) {
	l := s.layout(r, "Room unavailable", "rtc")
	l.Error = message
	renderHTML(w, "rtc-error.html", l, status)
}
func (s *Server) rtcPage(w http.ResponseWriter, r *http.Request) {
	s.accessMu.RLock()
	defer s.accessMu.RUnlock()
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
	n, mode, peer := "", "", ""
	if v != nil {
		n, mode = v.Network, v.Mode
		if v.TargetOwner != "" && u.Username != v.TargetOwner && u.Username != v.A.User {
			s.rtc.mu.Unlock()
			s.rtcProblem(w, r, rtcDenied, 403)
			return
		}
		if v.TargetOwner != "" {
			d := s.store.Snapshot()
			from, to := d.Nodes[v.SourceDevice], d.Nodes[v.TargetDevice]
			if from.Network != n || to.Network != n || from.Owner != v.A.User || to.Owner != v.TargetOwner || !s.rtcDeviceAvailable(from) || !s.rtcDeviceAvailable(to) || !s.rtcMemberValid(v.A, n) || !s.rtcMemberValid(v.B, n) {
				delete(s.rtc.rooms, id)
				s.rtc.mu.Unlock()
				s.rtcProblem(w, r, rtcMissing, 404)
				return
			}
			peer = v.A.User
			if u.Username == v.A.User {
				peer = v.TargetOwner
			}
		}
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
	renderHTML(w, "rtc.html", rtcView{Layout: s.layout(r, "Private room", "rtc"), RoomID: id, Network: n, Mode: mode, PeerName: peer, Invite: s.idp.Issuer + "/rtc/" + id, TURNEndpoint: s.turnEndpoint()}, 200)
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
	s.accessMu.RLock()
	defer s.accessMu.RUnlock()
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
	if room.TargetDevice != "" {
		d := s.store.Snapshot()
		from, to := d.Nodes[room.SourceDevice], d.Nodes[room.TargetDevice]
		if from.Network != room.Network || to.Network != room.Network || from.Owner != room.A.User || to.Owner != room.TargetOwner || !s.rtcDeviceAvailable(from) || !s.rtcDeviceAvailable(to) {
			delete(s.rtc.rooms, room.ID)
			fail(w, 410)
			return
		}
		if me.Session != room.A.Session && u.Username != room.TargetOwner {
			fail(w, 403)
			return
		}
	}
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
