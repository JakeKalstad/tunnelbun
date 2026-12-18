package relational

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
)

//go:embed invariants.sql
var invariantQuery string

// CheckInvariants checks persisted cross-table assumptions before serving requests.
// The caller holds the exclusive controller lease; the query uses one SQL snapshot.
// Full audit verification is intentionally a startup operation, not a polling query.
func CheckInvariants(ctx context.Context, db *sql.DB) error {
	var violation string
	err := db.QueryRowContext(ctx, invariantQuery+" LIMIT 1").Scan(&violation)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("relational invariant check: %w", err)
	}
	return fmt.Errorf("relational invariant violation: %s", violation)
}
