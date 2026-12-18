package core

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestIndependentServiceIdentityPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.json")
	s, err := openFixtureNetworks(path)
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.CreateServiceKey("admin", "agent-reader", "home", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.CreateServiceKey("admin", "AGENT-READER", "home", 1); !errors.Is(err, ErrConflict) && !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err = s.CreateServiceKey("admin", "bad-network", "nonexistent", 1); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	s, err = openFixtureNetworks(path)
	if err != nil {
		t.Fatal(err)
	}
	k, ok := s.AutomationKey(token)
	if !ok || !k.Service || k.Owner != "" || k.Scope != "read" || k.Network != "home" || k.IdentityVersion != 0 {
		t.Fatalf("unexpected service identity: %+v", k)
	}
	if err = s.RevokeAutomationKey("admin", k.ID); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if err = s.change(func(d *Data) error {
		entry := d.AutomationKeys[Hash(token)]
		entry.Expires = time.Now().Add(-time.Minute)
		d.AutomationKeys[Hash(token)] = entry
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok = s.AutomationKey(token); ok {
		t.Fatal("expired token accepted")
	}
	if len(s.ServiceKeys()) != 0 {
		t.Fatal("expired token listed as active")
	}
	if err = s.RevokeServiceKey("admin", k.ID); err != nil {
		t.Fatal(err)
	}
	s, err = openFixtureNetworks(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok = s.AutomationKey(token); ok {
		t.Fatal("revoked token accepted after restart")
	}
}
