package relational

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"time"

	"tunnelbun/internal/core"
	"tunnelbun/internal/identity"
	"tunnelbun/internal/persistence"
)

// Claim installs a fencing token and returns repositories bound to that token.
// Caller must hold the exclusive controller lock before calling Claim.
func Claim(ctx context.Context, db *sql.DB, dialect Dialect, instance, owner string, credentials ...*CredentialCipher) (*NetworkRepository, *IdentityRepository, error) {
	if instance == "" || owner == "" {
		return nil, nil, errors.New("missing installation or owner identifier")
	}
	err := WithinTx(ctx, db, dialect, func(s *Store) error {
		return s.affected(ctx, "UPDATE controller_installation SET owner=? WHERE id=1 AND instance=?", owner, instance)
	})
	if err != nil {
		return nil, nil, err
	}
	n, err := NewNetworkRepository(db, dialect)
	if err != nil {
		return nil, nil, err
	}
	i, err := NewIdentityRepository(db, dialect)
	if err != nil {
		return nil, nil, err
	}
	n.owner = owner
	i.owner = owner
	if len(credentials) > 0 {
		i.credentials = credentials[0]
	}
	return n, i, nil
}

// AuditHistory uses monotonically allocated, transactionally serialized IDs.
func AuditHistory(db *sql.DB, dialect Dialect, after int64, limit int) ([]persistence.AuditRecord, error) {
	if after < 0 || limit < 1 || limit > 1000 {
		return nil, errors.New("invalid audit page")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := New(db, dialect)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, s.query("SELECT id,source,sequence,at,actor,action,target FROM audit_events WHERE id>? ORDER BY id LIMIT ?"), after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]persistence.AuditRecord, 0)
	for rows.Next() {
		var r persistence.AuditRecord
		var at string
		if err = rows.Scan(&r.ID, &r.Source, &r.Event.Sequence, &at, &r.Event.Actor, &r.Event.Action, &r.Event.Target); err != nil {
			return nil, err
		}
		r.Event.At, err = time.Parse(time.RFC3339Nano, at)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CommitDomains commits network and identity changes, including audit events,
// in one fenced SQL transaction. Callers hold both domain locks in network,
// identity order until this returns and their in-memory state is published.
func (r *NetworkRepository) CommitDomains(i *IdentityRepository, before, after core.Data, oldIdentity, newIdentity identity.State) error {
	if i == nil || r.db != i.db || r.dialect != i.dialect || r.owner == "" || r.owner != i.owner {
		return errors.New("cross-domain repositories must share a claimed database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := WithinTx(ctx, r.db, r.dialect, func(s *Store) error {
		if err := s.checkOwner(ctx, r.owner); err != nil {
			return err
		}
		s.credentials = i.credentials
		if err := commitIdentity(ctx, s, oldIdentity, newIdentity, false); err != nil {
			return err
		}
		if reflect.DeepEqual(before, after) {
			return nil
		}
		return commitNetwork(ctx, s, before, after, false)
	})
	return checkCommitOutcome(err, r.onUnknownCommit)
}

// OnUnknownCommit installs the controller fail-stop hook before serving requests.
func (r *NetworkRepository) OnUnknownCommit(fn func(error))  { r.onUnknownCommit = fn }
func (r *IdentityRepository) OnUnknownCommit(fn func(error)) { r.onUnknownCommit = fn }
func checkCommitOutcome(err error, fn func(error)) error {
	if errors.Is(err, ErrCommitOutcomeUnknown) && fn != nil {
		fn(err)
	}
	return err
}
