package main

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tunnelbun/internal/core"
)

func TestInboxSurvivesControllerRestart(t *testing.T) {
	dir := t.TempDir()
	state, pw := filepath.Join(dir, "state.sqlite3"), filepath.Join(dir, "password")
	if err := os.WriteFile(pw, []byte("a-long-test-password"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DATABASE_DRIVER", "sqlite")
	t.Setenv("DATABASE_DSN_FILE", "")
	t.Setenv("DATABASE_FORMAT", "")
	lock, err := core.LockState(state)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	s, err := openControllerStorage(state, "", "admin", pw, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if s != nil {
			s.close()
		}
	}()
	if err = s.network.CreateNetwork(core.Network{ID: "home", Name: "Home", Prefix: "10.90.0.0/24"}, "admin"); err != nil {
		t.Fatal(err)
	}
	a, err := s.network.EnrollAuthorized("home", "admin", core.JoinRequest{Name: "phone", PublicKey: base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))}, true)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.network.EnrollAuthorized("home", "admin", core.JoinRequest{Name: "laptop", PublicKey: base64.StdEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))}, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id, _ := core.Secret()
	body := "Unique confidential inbox message"
	msg := core.InboxMessage{ID: id, Device: a.ID, Sender: "admin", SenderDevice: "laptop", Text: body, Created: time.Now()}
	if err = s.inbox.Send(ctx, msg); err != nil {
		t.Fatal(err)
	}
	s.close()
	s = nil
	raw, err := os.ReadFile(state)
	if err != nil || strings.Contains(string(raw), body) {
		t.Fatal("inbox body was not encrypted", err)
	}
	s, err = openControllerStorage(state, "", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	list, err := s.inbox.List(ctx, a.ID)
	if err != nil || len(list) != 1 || list[0].Text != body {
		t.Fatalf("restart inbox %v %v", list, err)
	}
	if err = s.inbox.Delete(ctx, b.ID, id); err != nil {
		t.Fatal(err)
	}
	if count, err := s.inbox.Count(ctx, a.ID); err != nil || count != 1 {
		t.Fatal("wrong device acknowledged message", count, err)
	}
	if err = s.inbox.Delete(ctx, a.ID, id); err != nil {
		t.Fatal(err)
	}
	if count, err := s.inbox.Count(ctx, a.ID); err != nil || count != 0 {
		t.Fatal(count, err)
	}
	msg.ID, _ = core.Secret()
	msg.Created = time.Now().Add(-8 * 24 * time.Hour)
	if err = s.inbox.Send(ctx, msg); err != nil {
		t.Fatal(err)
	}
	if list, err = s.inbox.List(ctx, a.ID); err != nil || len(list) != 0 {
		t.Fatal("expired messages returned", list, err)
	}
}
