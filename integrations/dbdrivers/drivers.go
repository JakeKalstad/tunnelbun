// Package dbdrivers registers the maintained SQL drivers for the relational
// persistence integration. Import it from the controller entry point.
package dbdrivers

import (
	"context"
	"database/sql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/mattn/go-sqlite3"
	"tunnelbun/internal/relational"
)

func Open(ctx context.Context, dialect relational.Dialect, dsn string) (*sql.DB, error) {
	return relational.OpenRegistered(ctx, dialect, dsn)
}
