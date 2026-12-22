package relational

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// OpenRegistered opens an explicitly selected database using a registered
// database/sql driver. It never falls back to a different engine.
// The caller owns the returned pool and must close it.
func OpenRegistered(ctx context.Context, dialect Dialect, dsn string) (*sql.DB, error) {
	var driver string
	switch dialect {
	case Postgres:
		driver = "pgx"
	case SQLite:
		driver = "sqlite3"
	default:
		return nil, errors.New("unsupported database dialect")
	}
	if dsn == "" {
		return nil, errors.New("database connection configuration required")
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, fmt.Errorf("%s database driver unavailable or configuration invalid", dialect)
	}
	if dialect == SQLite {
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
	} else {
		db.SetMaxOpenConns(16)
		db.SetMaxIdleConns(4)
		db.SetConnMaxIdleTime(5 * time.Minute)
		db.SetConnMaxLifetime(time.Hour)
	}
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("%s database connection failed", dialect)
	}
	return db, nil
}

// CheckVersion validates an already initialized entity database. It does not
// create tables on a missing or incompatible installation.
func CheckVersion(ctx context.Context, db *sql.DB) error {
	var count, version int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MAX(version),0) FROM tunnelbun_schema`).Scan(&count, &version); err != nil {
		return fmt.Errorf("read relational schema version: %w", err)
	}
	if count != 1 || version != 5 {
		return errors.New("incompatible relational schema version")
	}
	return nil
}
