package control

import (
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"tunnelbun/internal/core"
	"tunnelbun/internal/identity"
)

type rtcPresence struct {
	Member rtcMember
	Seen   time.Time
}

type rtcDevice struct {
	ID, Name, Network, Owner string
	Ready                    bool
}

type rtcInvitation struct {
	ID, Sender, Mode string
}

const rtcPresenceTTL = time.Minute

func (s *Server) inboxEnabled() bool {
	return !s.settings.ZeroDataRetention && s.settings.Inbox != nil
}

func ownedRTCDevice(d core.Data, u identity.User, id string) (core.Node, bool) {
	n, ok := d.Nodes[id]
	return n, ok && !n.Revoked && n.Owner == u.Username && allowed(u, n.Network)
}

func (s *Server) rtcDeviceAvailable(n core.Node) bool {
	u, ok := s.idp.Store.User(n.Owner)
	return !n.Revoked && ok && allowed(u, n.Network)
}

func (s *Server) rtcDeviceDirectory(v *rtcView, r *http.Request, u identity.User) error {
	d := s.store.Snapshot()
	v.InboxEnabled = s.inboxEnabled()
	for _, n := range d.Nodes {
		if _, ok := ownedRTCDevice(d, u, n.ID); ok && (v.Contact.ID == "" || (n.Network == v.Contact.Network && n.ID != v.Contact.ID)) {
			v.MyDevices = append(v.MyDevices, rtcDevice{ID: n.ID, Name: n.Name, Network: n.Network, Owner: n.Owner})
		}
	}
	sort.Slice(v.MyDevices, func(i, j int) bool {
		return v.MyDevices[i].Network+":"+v.MyDevices[i].Name < v.MyDevices[j].Network+":"+v.MyDevices[j].Name
	})
	id := r.URL.Query().Get("device")
	// A sole owned device is a convenient default, never an identity proof.
	if id == "" && len(v.MyDevices) == 1 && (v.Selected == "" || v.MyDevices[0].Network == v.Selected) {
		id = v.MyDevices[0].ID
	}
	if id == "" {
		return nil
	}
	me, ok := ownedRTCDevice(d, u, id)
	if !ok || (v.Contact.ID != "" && (me.Network != v.Contact.Network || id == v.Contact.ID)) {
		return core.ErrDenied
	}
	v.Device = id
	v.PushEnabled = s.pushEnabled()
	if v.PushEnabled {
		v.PushKey = s.settings.PushSender.Public
	}
	v.Selected = me.Network
	s.rtc.mu.Lock()
	now := time.Now()
	s.rtcPrune(now)
	if u.Admin() {
		for _, n := range d.Nodes {
			if n.ID == id || n.Network != me.Network || !s.rtcDeviceAvailable(n) {
				continue
			}
			p := s.rtcPresence[n.ID]
			ready := now.Sub(p.Seen) < rtcPresenceTTL && p.Member.User == n.Owner && s.rtcMemberValid(p.Member, n.Network)
			v.Directory = append(v.Directory, rtcDevice{ID: n.ID, Name: n.Name, Network: n.Network, Owner: n.Owner, Ready: ready})
		}
	}
	v.Invitations = s.rtcPendingInvitations(d, me)
	s.rtc.mu.Unlock()
	sort.Slice(v.Directory, func(i, j int) bool { return v.Directory[i].Name < v.Directory[j].Name })
	if v.InboxEnabled {
		var err error
		v.Messages, err = s.settings.Inbox.List(r.Context(), id)
		return err
	}
	return nil
}

// Caller holds rtc.mu and has already authenticated ownership of me.
func (s *Server) rtcPendingInvitations(d core.Data, me core.Node) []rtcInvitation {
	out := []rtcInvitation{}
	for _, room := range s.rtc.rooms {
		if room.TargetDevice != me.ID || room.TargetOwner != me.Owner || room.Network != me.Network || room.B.User != "" {
			continue
		}
		from := d.Nodes[room.SourceDevice]
		if from.Network != me.Network || from.Owner != room.A.User || !s.rtcDeviceAvailable(from) || !s.rtcMemberValid(room.A, room.Network) {
			continue
		}
		out = append(out, rtcInvitation{room.ID, room.A.User, room.Mode})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// rtcRecipient resolves a destination without returning an inventory to the
// caller. Ordinary users must address a known account, optionally naming a
// device. Only administrators may address raw third-party device IDs.
func (s *Server) rtcRecipient(d core.Data, u identity.User, me core.Node, form url.Values) (core.Node, bool) {
	target, username, device := form.Get("target"), strings.ToLower(strings.TrimSpace(form.Get("recipient"))), strings.TrimSpace(form.Get("recipient_device"))
	eligible := func(n core.Node) bool {
		return n.ID != "" && n.ID != me.ID && n.Network == me.Network && s.rtcDeviceAvailable(n)
	}
	if target != "" {
		n := d.Nodes[target]
		return n, u.Admin() && username == "" && device == "" && eligible(n)
	}
	if username == "" || len(username) > 128 || len(device) > 128 {
		return core.Node{}, false
	}
	var candidates []core.Node
	for _, n := range d.Nodes {
		if n.Owner == username && (device == "" || n.Name == device) && eligible(n) {
			candidates = append(candidates, n)
		}
	}
	if len(candidates) == 0 || (device != "" && len(candidates) != 1) {
		return core.Node{}, false
	}
	// Prefer a recently checked-in browser. Otherwise choose one stable
	// destination; a user-addressed inbox message is never broadcast.
	s.rtc.mu.Lock()
	defer s.rtc.mu.Unlock()
	now := time.Now()
	ready := func(n core.Node) bool {
		p := s.rtcPresence[n.ID]
		return now.Sub(p.Seen) < rtcPresenceTTL && p.Member.User == n.Owner && s.rtcMemberValid(p.Member, n.Network)
	}
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if ready(a) != ready(b) {
			return ready(a)
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.ID < b.ID
	})
	return candidates[0], true
}

func (s *Server) rtcRecipientUnavailable(w http.ResponseWriter, r *http.Request) {
	// Do not distinguish missing users, missing devices or forbidden networks.
	s.browserProblem(w, r, "Recipient unavailable", "Recipient unavailable on your selected network. Check the exact address and your own device, then try again.", "/rtc")
}

func (s *Server) rtcDeviceForm(w http.ResponseWriter, r *http.Request) {
	s.accessMu.RLock()
	defer s.accessMu.RUnlock()
	// The check-in endpoint also serves a background JSON heartbeat.
	// Do not let fetch follow a sign-in redirect and mistake HTML for JSON.
	heartbeat := r.PathValue("action") == "check-in" && r.ParseForm() == nil && r.PostForm.Get("heartbeat") == "1"
	sess, u, ok := s.idp.Auth(r)
	if heartbeat {
		if !ok {
			fail(w, http.StatusUnauthorized)
			return
		}
		if r.PostForm.Get("csrf") != sess.CSRF {
			fail(w, http.StatusForbidden)
			return
		}
	} else if !ok {
		s.signIn(w, r)
		return
	} else if !s.validBrowserForm(w, r, sess) {
		return
	}
	d := s.store.Snapshot()
	me, ok := ownedRTCDevice(d, u, r.PostForm.Get("device"))
	if !ok {
		if heartbeat {
			fail(w, 403)
		} else {
			s.forbidden(w, r)
		}
		return
	}
	back := "/rtc?device=" + url.QueryEscape(me.ID)
	switch r.PathValue("action") {
	case "check-in":
		now := time.Now()
		s.rtc.mu.Lock()
		if s.rtcPresence == nil {
			s.rtcPresence = map[string]rtcPresence{}
		}
		for id, p := range s.rtcPresence {
			if now.Sub(p.Seen) >= rtcPresenceTTL || p.Member.Session == rtcIdentity(sess).Session {
				delete(s.rtcPresence, id)
			}
		}
		s.rtcPresence[me.ID] = rtcPresence{rtcIdentity(sess), now}
		s.rtcPrune(now)
		invites := s.rtcPendingInvitations(d, me)
		s.rtc.mu.Unlock()
		if r.PostForm.Get("heartbeat") == "1" {
			unread := 0
			if s.inboxEnabled() {
				var err error
				unread, err = s.settings.Inbox.Count(r.Context(), me.ID)
				if err != nil {
					fail(w, 503)
					return
				}
			}
			writeJSON(w, map[string]any{"Unread": unread, "Invitations": len(invites), "Incoming": invites})
			return
		}
	case "decline":
		s.rtc.mu.Lock()
		s.rtcPrune(time.Now())
		room := s.rtc.rooms[r.PostForm.Get("room_id")]
		if room == nil || room.TargetDevice != me.ID || room.TargetOwner != u.Username || room.Network != me.Network || room.B.User != "" {
			s.rtc.mu.Unlock()
			fail(w, 404)
			return
		}
		delete(s.rtc.rooms, room.ID)
		s.rtc.mu.Unlock()
	case "send":
		if !s.allowRateRequest("rtc:"+u.Username, 30) {
			w.Header().Set("Retry-After", "60")
			fail(w, 429)
			return
		}
		if !s.inboxEnabled() {
			s.browserProblem(w, r, "Message storage unavailable", "Stored messages are unavailable under the current retention policy or controller configuration. Use a live private room instead.", "/rtc")
			return
		}
		to, ok := s.rtcRecipient(d, u, me, r.PostForm)
		if !ok {
			s.rtcRecipientUnavailable(w, r)
			return
		}
		msg := strings.TrimSpace(r.PostForm.Get("message"))
		if !validInboxText(msg) {
			http.Error(w, "Enter a message of 1–2000 bytes.", 400)
			return
		}
		id, err := core.Secret()
		if err != nil {
			fail(w, 500)
			return
		}
		err = s.settings.Inbox.Send(r.Context(), core.InboxMessage{ID: id, Device: to.ID, Sender: u.Username, SenderDevice: me.Name, Text: msg, Created: time.Now().UTC()})
		if errors.Is(err, core.ErrFull) {
			http.Error(w, "Inbox is full. Ask the recipient to clear messages.", 429)
			return
		}
		if err != nil {
			fail(w, 503)
			return
		}
		s.queuePush(to.ID)
	case "delete":
		if !s.inboxEnabled() {
			s.browserProblem(w, r, "Message storage unavailable", "Stored messages are unavailable under the current retention policy or controller configuration. Use a live private room instead.", "/rtc")
			return
		}
		if err := s.settings.Inbox.Delete(r.Context(), me.ID, r.PostForm.Get("message_id")); err != nil {
			fail(w, 503)
			return
		}
	default:
		fail(w, 404)
		return
	}
	if r.PathValue("action") == "send" {
		back += "&sent=1"
	}
	http.Redirect(w, r, back, 303)
}

func validInboxText(msg string) bool {
	if len(msg) == 0 || len(msg) > 2000 || !utf8.ValidString(msg) {
		return false
	}
	for _, r := range msg {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return false
		}
	}
	return true
}

func (s *Server) nodeInbox(w http.ResponseWriter, r *http.Request) {
	s.accessMu.RLock()
	defer s.accessMu.RUnlock()
	if !s.inboxEnabled() {
		fail(w, 403)
		return
	}
	id, token := r.PathValue("id"), bearer(r)
	n, ok := s.store.InboxDevice(id, token)
	if !ok || !s.rtcDeviceAvailable(n) {
		fail(w, 403)
		return
	}
	if r.Method == "POST" {
		var in struct{ ID string }
		if !decode(r, &in) || len(in.ID) != 43 {
			fail(w, 400)
			return
		}
		if err := s.settings.Inbox.Delete(r.Context(), id, in.ID); err != nil {
			fail(w, 503)
			return
		}
		writeJSON(w, map[string]bool{"OK": true})
		return
	}
	msgs, err := s.settings.Inbox.List(r.Context(), id)
	if err != nil {
		fail(w, 503)
		return
	}
	writeJSON(w, msgs)
}
