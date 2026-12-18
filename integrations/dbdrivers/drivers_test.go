package dbdrivers

import (
	"bytes"
	"context"
	"errors"
	"tunnelbun/internal/identity"
	"tunnelbun/internal/relational"
	"os"
	"path/filepath"
	"testing"
)

func TestSQLiteRepository(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, relational.SQLite, filepath.Join(t.TempDir(), "entity.db")+"?_foreign_keys=on")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = relational.Initialize(ctx, db, relational.SQLite); err != nil {
		t.Fatal(err)
	}
	if err = relational.CheckVersion(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err = relational.WithinTx(ctx, db, relational.SQLite, func(s *relational.Store) error {
		return s.InsertNetwork(ctx, relational.Network{ID: "n", Name: "test", Prefix: "10.1.0.0/24", Prefix6: "fd00::/64"})
	}); err != nil {
		t.Fatal(err)
	}
	s, err := relational.New(db, relational.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	n, err := s.Network(ctx, "n")
	if err != nil || n.Name != "test" {
		t.Fatalf("network: %+v %v", n, err)
	}
}

// This test requires the maintained SQLite driver, not the root module's mock.
func TestSQLiteIdentityRoundTrip(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, relational.SQLite, filepath.Join(t.TempDir(), "identity.db")+"?_foreign_keys=on")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = relational.Initialize(ctx, db, relational.SQLite); err != nil {
		t.Fatal(err)
	}
	repo, err := relational.NewIdentityRepository(db, relational.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.Load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fresh repository: %v", err)
	}
	passwordFile := filepath.Join(t.TempDir(), "password")
	if err = os.WriteFile(passwordFile, []byte("a-long-test-password"), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := identity.OpenRepository("", "admin", passwordFile, repo)
	if err != nil {
		t.Fatal(err)
	}
	before, err := repo.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err = store.RotateSigningKey("admin"); err != nil {
		t.Fatal(err)
	}
	after, err := repo.Load()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before.Key, after.Key) || len(after.RetiredKeys) != 1 || len(after.Audit) != 1 {
		t.Fatal("rotation not persisted")
	}
	if _, err = identity.OpenRepository("", "admin", "", repo); err != nil {
		t.Fatal(err)
	}
	// Exercise MFA and single-use recovery row persistence directly.
	next, err := repo.Load()
	if err != nil {
		t.Fatal(err)
	}
	u := next.Users["admin"]
	u.MFASecret = "test-secret"
	u.MFALast = 42
	u.RecoveryHashes = []string{"hash1", "hash2"}
	next.Users["admin"] = u
	if err = repo.Commit(after, next); err != nil {
		t.Fatal(err)
	}
	loaded, err := repo.Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Users["admin"].MFALast != 42 || len(loaded.Users["admin"].RecoveryHashes) != 2 {
		t.Fatal("MFA records lost")
	}
}
