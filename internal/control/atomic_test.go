package control

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"tunnelbun/internal/testfixture"

	"tunnelbun/internal/core"
	"tunnelbun/internal/identity"
)

func TestAtomicIdentityAccessPublication(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("a-long-test-password"), 0600); err != nil {
		t.Fatal(err)
	}
	ids := testIdentity(t, filepath.Join(dir, "identity.json"), pw)
	st, err := testfixture.OpenNetworks(filepath.Join(dir, "network.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = ids.AddGroup("admin", "tunnelbun-home", ""); err != nil {
		t.Fatal(err)
	}
	if err = ids.AddUser("admin", "alice", "Alice", "", "a-long-test-password"); err != nil {
		t.Fatal(err)
	}
	if err = ids.EditUser("admin", "alice", "Alice", "", "", []string{"tunnelbun-home"}, false); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	key[0] = 1
	_, err = st.EnrollAuthorized("home", "alice", core.JoinRequest{Name: "test", PublicKey: base64.StdEncoding.EncodeToString(key)}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.NewInvite("home", "alice"); err != nil {
		t.Fatal(err)
	}
	u, _ := ids.User("alice")
	if _, err = st.CreateAutomationKey("alice", "test", "home", "read", 1, u.Version); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("commit failed")
	fail := true
	calls := 0
	s := &Server{store: st, idp: &identity.Provider{Store: ids}, settings: Settings{CommitDomains: func(before, after core.Data, old, next identity.State) error {
		calls++
		if old.Users["alice"].Disabled || !next.Users["alice"].Disabled {
			t.Fatal("incorrect identity staging")
		}
		for id, n := range after.Nodes {
			if !n.Revoked || n.TokenHash != "" || before.Nodes[id].Revoked {
				t.Fatal("incorrect revocation staging")
			}
		}
		if len(after.Invites) != 0 || len(after.AutomationKeys) != 0 || len(after.Audit) != len(before.Audit)+3 {
			t.Fatal("incomplete staged access reconciliation")
		}
		if fail {
			return injected
		}
		return nil
	}}}
	mutate := func(st *identity.Store) error { return st.EditUser("admin", "alice", "Alice", "", "", nil, true) }
	if err = s.changeIdentityAccess(mutate); !errors.Is(err, injected) {
		t.Fatal(err)
	}
	u, _ = ids.User("alice")
	if u.Disabled {
		t.Fatal("failed transaction published identity")
	}
	for _, n := range st.Snapshot().Nodes {
		if n.Revoked {
			t.Fatal("failed transaction published network")
		}
	}
	fail = false
	if err = s.changeIdentityAccess(mutate); err != nil {
		t.Fatal(err)
	}
	u, _ = ids.User("alice")
	if !u.Disabled {
		t.Fatal("identity not published")
	}
	for _, n := range st.Snapshot().Nodes {
		if !n.Revoked {
			t.Fatal("network not published")
		}
	}
	if calls != 2 {
		t.Fatal(calls)
	}
}

func TestProductionRequiresAtomicCoordinator(t *testing.T) {
	if _, err := New(context.Background(), nil, Settings{}); err == nil || !strings.Contains(err.Error(), "transaction coordinator") {
		t.Fatal(err)
	}
}

func TestAtomicNetworkRetirement(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("a-long-test-password"), 0600); err != nil {
		t.Fatal(err)
	}
	ids := testIdentity(t, filepath.Join(dir, "identity.json"), pw)
	st, err := testfixture.OpenNetworks(filepath.Join(dir, "network.json"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ids.CreateInvitation("admin", "home", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err = ids.AddUser("admin", "alice", "Alice", "", "a-long-test-password"); err != nil {
		t.Fatal(err)
	}
	if err = ids.EditUser("admin", "alice", "Alice", "", "", []string{"tunnelbun-home"}, false); err != nil {
		t.Fatal(err)
	}
	initial, _ := ids.User("alice")
	if _, err = st.NewInvite("home", "alice"); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	key[0] = 1
	dev, err := st.EnrollAuthorized("home", "alice", core.JoinRequest{Name: "desk", PublicKey: base64.StdEncoding.EncodeToString(key)}, false)
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("transaction failure")
	failCommit := true
	calls := 0
	s := &Server{store: st, idp: &identity.Provider{Store: ids}, settings: Settings{CommitDomains: func(before, after core.Data, old, next identity.State) error {
		calls++
		if !after.RetiredNetworks["home"] || before.RetiredNetworks["home"] || len(after.Invites) != 0 {
			t.Fatal("network retirement not staged")
		}
		if _, ok := next.Groups["tunnelbun-home"]; ok {
			t.Fatal("group not removed")
		}
		if len(next.Users["alice"].Groups) != 0 || next.Users["alice"].Version != initial.Version+1 || !next.Invitations[core.Hash(raw)].Revoked {
			t.Fatal("identity retirement not staged")
		}
		if len(after.Audit) != len(before.Audit)+1 || next.Audit[len(next.Audit)-1].Action != "network.retire" {
			t.Fatal("missing audit")
		}
		if failCommit {
			return injected
		}
		return nil
	}}}
	if err = s.retireNetwork("home", "admin"); !errors.Is(err, core.ErrConflict) || calls != 0 {
		t.Fatal("active device did not prevent retirement", err)
	}
	if err = st.Revoke(dev.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if err = s.retireNetwork("home", "admin"); !errors.Is(err, injected) {
		t.Fatal(err)
	}
	if !s.networkExists("home") {
		t.Fatal("failed transaction removed network")
	}
	if _, ok := ids.Invitation(raw); !ok {
		t.Fatal("failed transaction revoked invitation")
	}
	if u, _ := ids.User("alice"); u.Version != initial.Version {
		t.Fatal("failed transaction changed user")
	}
	failCommit = false
	if err = s.retireNetwork("home", "admin"); err != nil {
		t.Fatal(err)
	}
	if s.networkExists("home") {
		t.Fatal("network not retired")
	}
	if _, ok := ids.Invitation(raw); ok {
		t.Fatal("invitation remains usable")
	}
	if u, _ := ids.User("alice"); len(u.Groups) != 0 || u.Version != initial.Version+1 {
		t.Fatal("group membership remains")
	}
	if calls != 2 {
		t.Fatal(calls)
	}
	// A lazily provisioned network need not have an identity group.
	s.settings.CommitDomains = func(_, _ core.Data, _, _ identity.State) error { return nil }
	if err = s.retireNetwork("p2p", "admin"); err != nil {
		t.Fatal(err)
	}
}
