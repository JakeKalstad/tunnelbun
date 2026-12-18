package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLocalDNSPreference(t *testing.T) {
	s := State{ID: "first", localDNSPreferencePath: filepath.Join(t.TempDir(), "node.json.local-dns")}
	if s.LocalDNSOptIn() {
		t.Fatal("gateway opted in automatically")
	}
	if err := s.SetLocalDNSPreference(true); err != nil {
		t.Fatal(err)
	}
	if !s.LocalDNSOptIn() {
		t.Fatal("preference missing")
	}
	info, err := os.Stat(s.localDNSPreferencePath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("preference is not private", err)
	}
	other := s
	other.ID = "second"
	if other.LocalDNSOptIn() {
		t.Fatal("preference leaked to new enrollment")
	}
	if err := s.SetLocalDNSPreference(false); err != nil || s.LocalDNSOptIn() {
		t.Fatal("could not clear preference", err)
	}
}
