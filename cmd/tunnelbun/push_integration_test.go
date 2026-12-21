package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tunnelbun/internal/core"
)

func TestPushSubscriptionSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	state, pw := filepath.Join(dir, "state.sqlite3"), filepath.Join(dir, "password")
	if e := os.WriteFile(pw, []byte("a-long-test-password"), 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("DATABASE_DRIVER", "sqlite")
	t.Setenv("DATABASE_DSN_FILE", "")
	t.Setenv("DATABASE_FORMAT", "")
	t.Setenv("TUNNELBUN_RETENTION", "standard")
	t.Setenv("TUNNELBUN_PUSH_CONTACT", "admin@example.com")
	lock, e := core.LockState(state)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	s, e := openControllerStorage(state, "", "admin", pw, true)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if s != nil {
			s.close()
		}
	}()
	if e = s.network.CreateNetwork(core.Network{ID: "home", Name: "Home", Prefix: "10.91.0.0/24"}, "admin"); e != nil {
		t.Fatal(e)
	}
	a, e := s.network.EnrollAuthorized("home", "admin", core.JoinRequest{Name: "phone", PublicKey: base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))}, true)
	if e != nil {
		t.Fatal(e)
	}
	b, e := s.network.EnrollAuthorized("home", "admin", core.JoinRequest{Name: "laptop", PublicKey: base64.StdEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))}, true)
	if e != nil {
		t.Fatal(e)
	}
	admin, _ := s.identity.User("admin")
	sub := core.PushSubscription{Endpoint: "https://fcm.googleapis.com/fcm/send/a-secret-capability"}
	key, e := ecdh.P256().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	sub.Keys.P256dh = base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	sub.Keys.Auth = base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	reg := core.PushRegistration{Device: a.ID, OwnerID: admin.ID, Subscription: sub}
	ctx := context.Background()
	if e = s.push.Register(ctx, reg); e != nil {
		t.Fatal(e)
	}
	pub, private := s.pushSender.Public, s.pushSender.Private
	s.close()
	s = nil
	raw, e := os.ReadFile(state)
	if e != nil || strings.Contains(string(raw), sub.Endpoint) || strings.Contains(string(raw), private) {
		t.Fatal("push capability or private key unencrypted", e)
	}
	s, e = openControllerStorage(state, "", "", "", false)
	if e != nil {
		t.Fatal(e)
	}
	if s.pushSender.Public != pub || s.pushSender.Private != private {
		t.Fatal("VAPID reset")
	}
	regs, e := s.push.List(ctx, a.ID)
	if e != nil || len(regs) != 1 || regs[0] != reg {
		t.Fatal("subscription lost", e)
	}
	other := reg
	other.Device = b.ID
	other.OwnerID = "other-user"
	if e = s.push.Register(ctx, other); !errors.Is(e, core.ErrDenied) {
		t.Fatal("cross-owner transfer", e)
	}
	if e = s.push.Remove(ctx, b.ID, admin.ID, sub.Endpoint); e != nil {
		t.Fatal(e)
	}
	regs, e = s.push.List(ctx, a.ID)
	if e != nil || len(regs) != 1 {
		t.Fatal("cross-device removal", e)
	}
	reg.Device = b.ID
	if e = s.push.Register(ctx, reg); e != nil {
		t.Fatal(e)
	}
	regs, e = s.push.List(ctx, a.ID)
	if e != nil || len(regs) != 0 {
		t.Fatal("same owner move", e)
	}
	if e = s.network.Revoke(b.ID, "admin"); e != nil {
		t.Fatal(e)
	}
	regs, e = s.push.List(ctx, b.ID)
	if e != nil || len(regs) != 0 {
		t.Fatal("revoked push remains", e)
	}
	s.close()
	s = nil
	t.Setenv("TUNNELBUN_RETENTION", "zdr")
	s, e = openControllerStorage(state, "", "", "", false)
	if e != nil {
		t.Fatal(e)
	}
	if s.push != nil || s.pushSender != nil {
		t.Fatal("push initialized in ZDR")
	}
}
