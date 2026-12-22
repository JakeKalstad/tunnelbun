package relational

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"strings"

	"tunnelbun/internal/core"
	"tunnelbun/internal/identity"
)

//go:embed schema.sql
var Schema string

// Initialize creates the first schema in an explicitly empty, dedicated DB.
// Existing controller databases must never be passed here. DDL and version
// publication share a transaction; repeated initialization fails safely.
func Initialize(ctx context.Context, db *sql.DB, dialect Dialect) error {
	return WithinTx(ctx, db, dialect, func(s *Store) error { return initializeSchema(ctx, s, dialect) })
}

func initializeSchema(ctx context.Context, s *Store, dialect Dialect) error {
	if dialect == SQLite {
		var enabled int
		if err := s.db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&enabled); err != nil {
			return err
		}
		if enabled != 1 {
			return fmt.Errorf("SQLite foreign keys must be enabled on every connection")
		}
	}
	if err := s.exec(ctx, `CREATE TABLE tunnelbun_schema (version INTEGER PRIMARY KEY CHECK(version=5))`); err != nil {
		return err
	}
	schema := Schema
	if dialect == SQLite {
		schema = strings.ReplaceAll(schema, "BYTEA", "BLOB")
	}
	for _, stmt := range strings.Split(schema, ";") {
		if strings.TrimSpace(stmt) != "" {
			if err := s.exec(ctx, stmt); err != nil {
				return err
			}
		}
	}
	return s.exec(ctx, `INSERT INTO tunnelbun_schema(version) VALUES(5)`)
}

// Bootstrap publishes schema and both domains in one transaction.
func Bootstrap(ctx context.Context, db *sql.DB, dialect Dialect, network core.Data, account identity.State, instance string, credentials ...*CredentialCipher) error {
	if instance == "" {
		return fmt.Errorf("installation identifier required")
	}
	return WithinTx(ctx, db, dialect, func(s *Store) error {
		if err := initializeSchema(ctx, s, dialect); err != nil {
			return err
		}
		if err := commitNetwork(ctx, s, core.Data{}, network, true); err != nil {
			return err
		}
		if len(credentials) > 0 {
			s.credentials = credentials[0]
		}
		if err := commitIdentity(ctx, s, identity.State{}, account, true); err != nil {
			return err
		}
		return s.exec(ctx, "INSERT INTO controller_installation(id,instance) VALUES(1,?)", instance)
	})
}
