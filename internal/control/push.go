package control

import (
	"context"
	"errors"
	"net/http"
	"time"

	"tunnelbun/internal/core"
	"tunnelbun/internal/mobilepush"
)

func (s *Server) pushEnabled() bool {
	return s.secure && !s.settings.ZeroDataRetention && s.settings.Push != nil && s.settings.PushSender != nil
}
func (s *Server) pushRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /rtc-push", s.pushRegistration)
	for path, asset := range map[string]string{
		"/rtc-push-sw.js":  "rtc-push-sw.js",
		"/rtc-push.js":     "rtc-push.js",
		"/rtc.webmanifest": "rtc.webmanifest",
	} {
		m.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			b, err := assets.ReadFile("web/" + asset)
			if err != nil {
				fail(w, 404)
				return
			}
			if asset == "rtc.webmanifest" {
				w.Header().Set("Content-Type", "application/manifest+json")
			} else {
				w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			}
			w.Write(b)
		})
	}
}
func (s *Server) pushRegistration(w http.ResponseWriter, r *http.Request) {
	s.accessMu.RLock()
	defer s.accessMu.RUnlock()
	sess, u, ok := s.idp.Auth(r)
	var in struct {
		CSRF, Device, Action string
		Subscription         core.PushSubscription
	}
	if !s.pushEnabled() {
		fail(w, 403)
		return
	}
	if !ok {
		fail(w, http.StatusUnauthorized)
		return
	}
	if !decode(r, &in) || in.CSRF != sess.CSRF {
		fail(w, 403)
		return
	}
	n, ok := ownedRTCDevice(s.store.Snapshot(), u, in.Device)
	if !ok {
		fail(w, 403)
		return
	}
	var err error
	switch in.Action {
	case "enable":
		if mobilepush.Validate(in.Subscription) != nil {
			fail(w, 400)
			return
		}
		err = s.settings.Push.Register(r.Context(), core.PushRegistration{Device: n.ID, OwnerID: u.ID, Subscription: in.Subscription})
	case "disable":
		if len(in.Subscription.Endpoint) > 3000 || in.Subscription.Endpoint == "" {
			fail(w, 400)
			return
		}
		err = s.settings.Push.Remove(r.Context(), n.ID, u.ID, in.Subscription.Endpoint)
	case "status":
		regs, e := s.settings.Push.List(r.Context(), n.ID)
		if e != nil {
			fail(w, 503)
			return
		}
		for _, reg := range regs {
			if reg.OwnerID == u.ID && reg.Subscription == in.Subscription {
				writeJSON(w, map[string]bool{"Enabled": true})
				return
			}
		}
		writeJSON(w, map[string]bool{"Enabled": false})
		return
	default:
		fail(w, 400)
		return
	}
	if errors.Is(err, core.ErrDenied) {
		fail(w, 403)
		return
	}
	if errors.Is(err, core.ErrFull) {
		http.Error(w, "Too many browser subscriptions; disable an existing subscription.", 429)
		return
	}
	if err != nil {
		fail(w, 503)
		return
	}
	writeJSON(w, map[string]bool{"Enabled": in.Action == "enable"})
}
func (s *Server) queuePush(device string) {
	if s.pushQueue == nil {
		return
	}
	select {
	case s.pushQueue <- device:
	default:
	}
}
func (s *Server) pushLoop(ctx context.Context) {
	last := map[string]time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case device := <-s.pushQueue:
			now := time.Now()
			for id, at := range last {
				if now.Sub(at) > time.Minute {
					delete(last, id)
				}
			}
			if at, ok := last[device]; ok && now.Sub(at) < 30*time.Second {
				continue
			}
			last[device] = now
			s.sendDevicePush(ctx, device)
		}
	}
}
func (s *Server) sendDevicePush(ctx context.Context, device string) {
	// Resolve current ownership individually immediately before dispatch.
	n, ok := s.store.Snapshot().Nodes[device]
	if !ok || !s.rtcDeviceAvailable(n) {
		return
	}
	u, ok := s.idp.Store.User(n.Owner)
	if !ok {
		return
	}
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	regs, err := s.settings.Push.List(c, device)
	cancel()
	if err != nil {
		return
	}
	for _, reg := range regs {
		if reg.OwnerID != u.ID {
			continue
		}
		n, ok = s.store.Snapshot().Nodes[device]
		if !ok || n.Owner != u.Username || !s.rtcDeviceAvailable(n) {
			return
		}
		c, cancel := context.WithTimeout(ctx, 12*time.Second)
		status, err := s.settings.PushSender.Send(c, reg)
		cancel()
		if err == nil && (status == 404 || status == 410) {
			c, cancel := context.WithTimeout(ctx, 5*time.Second)
			_ = s.settings.Push.Remove(c, device, reg.OwnerID, reg.Subscription.Endpoint)
			cancel()
		}
	}
}
