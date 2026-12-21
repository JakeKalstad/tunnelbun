package core

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
)

func TestAIWorkspaceTrackingDurable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.json")
	s, e := openFixtureNetworks(path)
	if e != nil {
		t.Fatal(e)
	}
	h, _, e := s.RegisterExecutionHost("kube-local", "admin")
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 8; i++ {
		if e = s.SetAIWorkspace(h.ID, fmt.Sprintf("ai-%d", i), "admin", true); e != nil {
			t.Fatal(e)
		}
	}
	if e = s.SetAIWorkspace(h.ID, "ai-extra", "admin", true); !errors.Is(e, ErrFull) {
		t.Fatal(e)
	}
	if e = s.SetAIWorkspace(h.ID, "default", "admin", true); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	s, e = openFixtureNetworks(path)
	if e != nil {
		t.Fatal(e)
	}
	names := s.AIWorkspaceNames(h.ID)
	if len(names) != 8 {
		t.Fatal(names)
	}
	names[0] = "changed"
	if s.AIWorkspaceNames(h.ID)[0] != "ai-0" {
		t.Fatal("alias")
	}
	if e = s.SetAIWorkspace(h.ID, "ai-0", "admin", false); e != nil {
		t.Fatal(e)
	}
	s, e = openFixtureNetworks(path)
	if e != nil {
		t.Fatal(e)
	}
	if len(s.AIWorkspaceNames(h.ID)) != 7 {
		t.Fatal("forget not durable")
	}
	if e = s.RevokeExecutionHost(h.ID, "admin"); e != nil {
		t.Fatal(e)
	}
	if len(s.AIWorkspaceNames(h.ID)) != 0 {
		t.Fatal("revoked inventory")
	}
	if e = s.SetAIWorkspace(h.ID, "ai-new", "admin", true); !errors.Is(e, ErrDenied) {
		t.Fatal(e)
	}
}
