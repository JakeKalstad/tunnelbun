package dbdrivers

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"tunnelbun/internal/identity"
	"tunnelbun/internal/relational"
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

func TestAutomationSchemaUpgrade(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, relational.SQLite, filepath.Join(t.TempDir(), "upgrade.db")+"?_foreign_keys=on")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = relational.Initialize(ctx, db, relational.SQLite); err != nil {
		t.Fatal(err)
	}
	// Construct the v4 constraint and a real existing credential without
	// altering any other table.
	for _, q := range []string{
		"INSERT INTO controller_installation(id,instance) VALUES(1,'fixture')",
		"INSERT INTO networks(id,name,description,prefix,prefix6) VALUES('home','Home','','10.1.0.0/24','')",
		"DROP TABLE automation_keys",
		"CREATE TABLE automation_keys(token_hash TEXT PRIMARY KEY NOT NULL,id TEXT NOT NULL UNIQUE,name TEXT NOT NULL,owner TEXT NOT NULL,network_id TEXT NOT NULL REFERENCES networks(id),scope TEXT NOT NULL CHECK(scope IN ('read','devices','network')),expires TEXT NOT NULL,identity_version BIGINT NOT NULL,service BOOLEAN NOT NULL,CHECK(NOT service OR scope='read'),CHECK(service OR identity_version>0))",
		"INSERT INTO automation_keys VALUES('hash','id','key','admin','home','network','2099-01-01T00:00:00Z',1,false)",
		"DROP TABLE tunnelbun_schema",
		"CREATE TABLE tunnelbun_schema(version INTEGER PRIMARY KEY CHECK(version=4))",
		"INSERT INTO tunnelbun_schema VALUES(4)",
	} {
		if _, err = db.ExecContext(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	if err = relational.UpgradeAutomationSchema(ctx, db, relational.SQLite, "wrong"); err == nil {
		t.Fatal("wrong installation migrated")
	}
	if err = relational.UpgradeAutomationSchema(ctx, db, relational.SQLite, "fixture"); err != nil {
		t.Fatal(err)
	}
	if err = relational.UpgradeAutomationSchema(ctx, db, relational.SQLite, "fixture"); err != nil {
		t.Fatal(err)
	}
	if err = relational.CheckVersion(ctx, db); err != nil {
		t.Fatal(err)
	}
	var scope string
	if err = db.QueryRowContext(ctx, "SELECT scope FROM automation_keys WHERE id='id'").Scan(&scope); err != nil || scope != "network" {
		t.Fatal(scope, err)
	}
	if _, err = db.ExecContext(ctx, "INSERT INTO automation_keys VALUES('new-hash','new-id','new','admin','home','controller','2099-01-01T00:00:00Z',1,false)"); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, "UPDATE automation_keys SET service=true WHERE id='new-id'"); err == nil {
		t.Fatal("service key acquired global scope")
	}
}
