package identity

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestOfflinePasswordResetPreservesIdentity(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "pw")
	if e := os.WriteFile(p, []byte("old-password-123"), 0600); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(d, "identity.json")
	s, e := Open(path, "admin", p)
	if e != nil {
		t.Fatal(e)
	}
	u, _ := s.User("admin")
	key := append([]byte(nil), s.d.Key...)
	if e = s.AddGroup("admin", "tunnelbun-home", "Home"); e != nil {
		t.Fatal(e)
	}
	if e = s.ResetAdminPassword("admin", "new-password-123"); e != nil {
		t.Fatal(e)
	}
	s, e = Open(path, "admin", p)
	if e != nil {
		t.Fatal(e)
	}
	v, ok := s.Authenticate("admin", "new-password-123")
	if !ok || v.ID != u.ID || v.Version <= u.Version || !bytes.Equal(key, s.d.Key) {
		t.Fatal("identity not preserved")
	}
	if _, ok = s.Authenticate("admin", "old-password-123"); ok {
		t.Fatal("old password accepted")
	}
	if _, ok = s.d.Groups["tunnelbun-home"]; !ok {
		t.Fatal("group lost")
	}
}
