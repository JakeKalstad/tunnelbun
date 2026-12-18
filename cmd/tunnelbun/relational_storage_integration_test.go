package main

import (
	"database/sql"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tunnelbun/internal/core"
	"tunnelbun/internal/identity"
)

func TestRelationalSQLiteControllerRoundTrip(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state.sqlite3")
	password := filepath.Join(dir, "bootstrap")
	if err := os.WriteFile(password, []byte("a-long-test-password"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DATABASE_DRIVER", "sqlite")
	t.Setenv("DATABASE_DSN_FILE", "")
	lock, err := core.LockState(state)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	s, err := openControllerStorage(state, "", "admin", password, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.network.Snapshot().Networks) != 0 {
		t.Fatal("fresh SQL installation seeded networks")
	}
	if err = s.network.CreateNetwork(core.Network{ID: "test", Name: "Test", Prefix: "10.99.0.0/24"}, "admin"); err != nil {
		s.close()
		t.Fatal(err)
	}
	if err = s.identity.RotateSigningKey("admin"); err != nil {
		s.close()
		t.Fatal(err)
	}
	a, err := s.audit(0, 1)
	if err != nil || len(a) != 1 || a[0].Source != "network" {
		s.close()
		t.Fatalf("first audit page: %v %v", a, err)
	}
	b, err := s.audit(a[0].ID, 1)
	if err != nil || len(b) != 1 || b[0].Source != "identity" {
		s.close()
		t.Fatalf("second audit page: %v %v", b, err)
	}
	s.close()
	s, err = openControllerStorage(state, "", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	a, err = s.audit(0, 10)
	if err != nil || len(a) != 2 {
		t.Fatalf("audit after restart: %v %v", a, err)
	}
	// Duplicate network is rejected by reloaded domain state.
	if err = s.network.CreateNetwork(core.Network{ID: "test", Name: "Test", Prefix: "10.99.0.0/24"}, "admin"); err == nil {
		t.Fatal("network state lost")
	}
}

// Exercise a real SQL failure after identity writes, then verify both domains
// and the audit cursor after restart. Run with the standard driver-linked build.
func TestRelationalSQLiteAtomicAccessChange(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state.sqlite3")
	password := filepath.Join(dir, "bootstrap")
	if err := os.WriteFile(password, []byte("a-long-test-password"), 0600); err != nil {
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
	s, err := openControllerStorage(state, "", "admin", password, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if s != nil {
			s.close()
		}
	}()
	if err = s.network.CreateNetwork(core.Network{ID: "home", Name: "Home"}, "admin"); err != nil {
		t.Fatal(err)
	}
	if err = s.identity.AddGroup("admin", "tunnelbun-home", ""); err != nil {
		t.Fatal(err)
	}
	if err = s.identity.AddUser("admin", "alice", "Alice", "", "a-long-test-password"); err != nil {
		t.Fatal(err)
	}
	if err = s.identity.EditUser("admin", "alice", "Alice", "", "", []string{"tunnelbun-home"}, false); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	key[0] = 1
	device, err := s.network.EnrollAuthorized("home", "alice", core.JoinRequest{Name: "test", PublicKey: base64.StdEncoding.EncodeToString(key)}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.network.NewInvite("home", "alice"); err != nil {
		t.Fatal(err)
	}
	before, err := s.audit(0, 100)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := sql.Open("sqlite3", state)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err = admin.Exec(`CREATE TRIGGER fail_revocation BEFORE UPDATE ON devices WHEN NEW.revoked=true BEGIN SELECT RAISE(ABORT,'injected network failure'); END`); err != nil {
		t.Fatal(err)
	}
	disable := func() error {
		return s.network.AtomicAccessChange(func(prepare func(func(string, string) bool) (core.Data, core.Data)) error {
			return s.identity.AtomicChange(func(st *identity.Store) error { return st.EditUser("admin", "alice", "Alice", "", "", nil, true) }, func(old, next identity.State) error {
				a, b := prepare(func(owner, network string) bool { u, ok := next.Users[owner]; return ok && u.CanLogin() && u.Admin() })
				return s.commitDomains(a, b, old, next)
			})
		})
	}
	verify := func(disabled bool, auditCount int) {
		t.Helper()
		u, ok := s.identity.User("alice")
		if !ok || u.Disabled != disabled {
			t.Fatal("identity state diverged")
		}
		n, ok := s.network.Snapshot().Nodes[device.ID]
		if !ok || n.Revoked != disabled {
			t.Fatal("network state diverged")
		}
		rows, e := s.audit(0, 100)
		if e != nil || len(rows) != auditCount {
			t.Fatalf("audit diverged: count=%d error=%v", len(rows), e)
		}
		for j, row := range rows {
			if row.ID != int64(j+1) {
				t.Fatal("audit cursor gap")
			}
		}
	}
	restart := func() {
		t.Helper()
		s.close()
		s = nil
		s, err = openControllerStorage(state, "", "", "", false)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err = disable(); err == nil {
		t.Fatal("trigger did not abort transaction")
	}
	verify(false, len(before))
	restart()
	verify(false, len(before))
	if _, err = admin.Exec(`DROP TRIGGER fail_revocation`); err != nil {
		t.Fatal(err)
	}
	if err = disable(); err != nil {
		t.Fatal(err)
	}
	verify(true, len(before)+3)
	restart()
	verify(true, len(before)+3)
}

// Exercise targeted revocation and retirement with real database rollback and restart.
func TestRelationalSQLiteNetworkRetirement(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state.sqlite3")
	password := filepath.Join(dir, "bootstrap")
	if err := os.WriteFile(password, []byte("a-long-test-password"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DATABASE_DRIVER", "sqlite")
	t.Setenv("DATABASE_DSN_FILE", "")
	lock, err := core.LockState(state)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	s, err := openControllerStorage(state, "", "admin", password, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if s != nil {
			s.close()
		}
	}()
	if err = s.network.CreateNetwork(core.Network{ID: "home", Name: "Home test network"}, "admin"); err != nil {
		t.Fatal(err)
	}
	raw, err := s.identity.CreateInvitation("admin", "home", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	key[0] = 2
	dev, err := s.network.EnrollAuthorized("home", "admin", core.JoinRequest{Name: "desk", PublicKey: base64.StdEncoding.EncodeToString(key), Endpoint: "192.0.2.1:51820"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.network.SetGateway("home", dev.ID, "192.168.51.0/24", "admin", true); err != nil {
		t.Fatal(err)
	}
	admin, err := sql.Open("sqlite3", state)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err = admin.Exec(`CREATE TRIGGER fail_device_audit BEFORE INSERT ON audit_events WHEN NEW.action='node.revoke' BEGIN SELECT RAISE(ABORT,'injected audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err = s.network.Revoke(dev.ID, "admin"); err == nil {
		t.Fatal("audit failure not returned")
	}
	if s.network.Snapshot().Nodes[dev.ID].Revoked || s.network.Snapshot().Gateways["home"].NodeID != dev.ID {
		t.Fatal("device or gateway changed on rollback")
	}
	var revoked bool
	var hash string
	if err = admin.QueryRow(`SELECT revoked,token_hash FROM devices WHERE id=?`, dev.ID).Scan(&revoked, &hash); err != nil || revoked || hash == "" {
		t.Fatal("durable device rollback failed", err)
	}
	if _, err = admin.Exec(`DROP TRIGGER fail_device_audit`); err != nil {
		t.Fatal(err)
	}
	if err = s.network.Revoke(dev.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if err = admin.QueryRow(`SELECT revoked,token_hash FROM devices WHERE id=?`, dev.ID).Scan(&revoked, &hash); err != nil || !revoked || hash != "" {
		t.Fatal("durable device revocation failed", err)
	}
	retire := func() error {
		return s.network.AtomicNetworkRetirement("home", "admin", func(a, b core.Data) error {
			return s.identity.AtomicChange(func(st *identity.Store) error { return st.RetireNetwork("admin", "home") }, func(c, d identity.State) error { return s.commitDomains(a, b, c, d) })
		})
	}
	before, err := s.audit(0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = admin.Exec(`CREATE TRIGGER fail_network_retire BEFORE DELETE ON networks WHEN OLD.id='home' BEGIN SELECT RAISE(ABORT,'injected network failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err = retire(); err == nil {
		t.Fatal("retirement trigger did not abort")
	}
	if _, ok := s.identity.Invitation(raw); !ok || !s.network.NetworkExists("home") {
		t.Fatal("failed retirement published")
	}
	restart := func() {
		t.Helper()
		s.close()
		s = nil
		s, err = openControllerStorage(state, "", "", "", false)
		if err != nil {
			t.Fatal(err)
		}
	}
	restart()
	if _, ok := s.identity.Invitation(raw); !ok || !s.network.NetworkExists("home") {
		t.Fatal("failed retirement persisted")
	}
	if _, err = admin.Exec(`DROP TRIGGER fail_network_retire`); err != nil {
		t.Fatal(err)
	}
	if err = retire(); err != nil {
		t.Fatal(err)
	}
	restart()
	if _, ok := s.identity.Invitation(raw); ok || s.network.NetworkExists("home") || !s.network.NetworkRetired("home") {
		t.Fatal("retirement not durable")
	}
	rows, err := s.audit(0, 100)
	if err != nil || len(rows) != len(before)+2 {
		t.Fatal("retirement audit count", len(rows), err)
	}
}

func TestRelationalSQLiteRejectsCorruptAuditCursor(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state.sqlite3")
	pw := filepath.Join(dir, "bootstrap")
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
	s.close()
	db, err := sql.Open("sqlite3", state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("UPDATE audit_cursor SET last_id=7 WHERE id=1"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	db.Close()
	if s, err = openControllerStorage(state, "", "", "", false); err == nil {
		s.close()
		t.Fatal("corrupt audit cursor accepted")
	}
}

// Run with the real SQLite driver: assert ciphertext at rest and fail-closed
// restart when the independent installation key does not match.
func TestRelationalSQLiteIdentityEncryption(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state.sqlite3")
	password := filepath.Join(dir, "bootstrap")
	if err := os.WriteFile(password, []byte("a-long-test-password"), 0600); err != nil {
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
	s, err := openControllerStorage(state, "", "admin", password, true)
	if err != nil {
		t.Fatal(err)
	}
	s.close()
	db, err := sql.Open("sqlite3", state)
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	err = db.QueryRow("SELECT key_bytes FROM signing_keys WHERE active=true").Scan(&raw)
	db.Close()
	if err != nil || len(raw) < 4 || string(raw[:4]) != "tb1:" {
		t.Fatal("active signing key not encrypted", err)
	}
	path := state + ".identity-key"
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	other := []byte(`"` + base64.StdEncoding.EncodeToString(make([]byte, 32)) + `"`)
	if err = os.WriteFile(path, other, 0600); err != nil {
		t.Fatal(err)
	}
	if s, err = openControllerStorage(state, "", "", "", false); err == nil {
		s.close()
		t.Fatal("incorrect encryption key accepted")
	}
	if err = os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	s, err = openControllerStorage(state, "", "", "", false)
	if err != nil {
		t.Fatal("matching key failed", err)
	}
	s.close()
}
