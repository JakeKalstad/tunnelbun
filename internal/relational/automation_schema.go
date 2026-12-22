package relational

import (
	"context"
	"database/sql"
	"fmt"
)

// UpgradeAutomationSchema runs only under the installation's exclusive controller
// lock. It verifies installation identity before changing an existing database.
// The version bump prevents a previous controller from accepting new scopes.
func UpgradeAutomationSchema(ctx context.Context, db *sql.DB, dialect Dialect, instance string) error {
	return WithinTx(ctx, db, dialect, func(s *Store) error {
		var count, version int
		var actual string
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*), COALESCE(MAX(version),0) FROM tunnelbun_schema").Scan(&count, &version); err != nil {
			return err
		}
		if err := s.db.QueryRowContext(ctx, "SELECT instance FROM controller_installation WHERE id=1").Scan(&actual); err != nil {
			return err
		}
		if count != 1 || actual != instance || instance == "" {
			return fmt.Errorf("installation or schema mismatch")
		}
		if version == 5 {
			return nil
		}
		if version != 4 {
			return fmt.Errorf("unsupported schema version")
		}
		statements := []string{
			`CREATE TABLE automation_keys_v5 (
 token_hash TEXT PRIMARY KEY NOT NULL, id TEXT NOT NULL UNIQUE,
 name TEXT NOT NULL, owner TEXT NOT NULL, network_id TEXT NOT NULL REFERENCES networks(id),
 scope TEXT NOT NULL CHECK(scope IN ('read','devices','network','controller-read','controller')),
 expires TEXT NOT NULL, identity_version BIGINT NOT NULL, service BOOLEAN NOT NULL,
 CHECK(NOT service OR scope='read'), CHECK(service OR identity_version>0))`,
			`INSERT INTO automation_keys_v5 SELECT token_hash,id,name,owner,network_id,scope,expires,identity_version,service FROM automation_keys`,
			`DROP TABLE automation_keys`,
			`ALTER TABLE automation_keys_v5 RENAME TO automation_keys`,
			`DROP TABLE tunnelbun_schema`,
			`CREATE TABLE tunnelbun_schema(version INTEGER PRIMARY KEY CHECK(version=5))`,
			`INSERT INTO tunnelbun_schema VALUES(5)`,
		}
		for _, q := range statements {
			if err := s.exec(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
}
