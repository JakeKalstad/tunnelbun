package core

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAuthorizedEnrollmentDoesNotConsumeInvites(t *testing.T) {
	s, e := openFixtureNetworks(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.EnrollAuthorized("home", "alice", JoinRequest{Name: "agent", PublicKey: key(1)}, true); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 10; i++ {
		if _, e = s.EnrollAuthorized("home", "alice", JoinRequest{Name: "agent", PublicKey: key(2)}, true); !errors.Is(e, ErrConflict) {
			t.Fatal(e)
		}
	}
	if len(s.data.Invites) != 0 || len(s.data.Nodes) != 1 {
		t.Fatal("failed authorized enrollment changed registry")
	}
}
func TestAutomationLegacyAndDuplicateKeys(t *testing.T) {
	s, e := openFixtureNetworks(filepath.Join(t.TempDir(), "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	legacy, _ := Secret()
	h := Hash(legacy)
	s.data.AutomationKeys = make(map[string]AutomationKey)
	s.data.AutomationKeys[h] = AutomationKey{ID: h[:24], Owner: "alice", Expires: time.Now().Add(time.Hour)}
	if _, ok := s.AutomationKey(legacy); ok {
		t.Fatal("legacy key accepted")
	}
	token, e := s.CreateAutomationKey("alice", "agent", "home", "read", 1, 1)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CreateAutomationKey("alice", "AGENT", "home", "read", 1, 1); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if _, ok := s.AutomationKey(token); !ok {
		t.Fatal("new key invalid")
	}
	if _, e = s.CreateAutomationKey("alice", "agent", "home", "read", 1, 2); e != nil {
		t.Fatal(e)
	}
	if _, ok := s.AutomationKey(token); ok {
		t.Fatal("old generation persisted after rotation")
	}
}

func TestReadPrivateState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state")
	if e := os.WriteFile(path, []byte("{}"), 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := ReadPrivateState(path); e == nil {
		t.Fatal("accepted world-readable state")
	}
	if e := os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := ReadPrivateState(path); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(dir, "link")
	if e := os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if _, e := ReadPrivateState(link); e == nil {
		t.Fatal("accepted symlink")
	}
}
