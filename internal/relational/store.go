// Package relational defines the entity-level persistence boundary for the
// controller storage implementation. It does not use registry JSON payloads.
package relational

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type Dialect string

const (
	SQLite   Dialect = "sqlite"
	Postgres Dialect = "postgres"
)

type Network struct{ ID, Name, Description, Prefix, Prefix6 string }
type Device struct {
	ID, NetworkID, Name, PublicKey, Endpoint, IP, IP6, TokenHash, Owner string
	Created                                                             time.Time
	Revoked, Static                                                     bool
}
type User struct {
	ID, Username, Name, Email, PasswordHash, Source string
	Disabled                                        bool
	Version                                         int64
}
type Audit struct {
	Source, Actor, Action, Target string
	Sequence                      int64
	At                            time.Time
}

// Executor is intentionally satisfied by database/sql transactions and mock
// executors. Driver registration and connection ownership belong to callers.
type Executor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}
type Store struct {
	db          Executor
	dialect     Dialect
	credentials *CredentialCipher
}

func New(db Executor, dialect Dialect) (*Store, error) {
	if db == nil || (dialect != SQLite && dialect != Postgres) {
		return nil, errors.New("invalid relational backend")
	}
	return &Store{db: db, dialect: dialect}, nil
}
func (s *Store) query(q string) string {
	if s.dialect != Postgres {
		return q
	}
	var b strings.Builder
	n := 0
	for _, c := range q {
		if c == '?' {
			n++
			fmt.Fprintf(&b, "$%d", n)
		} else {
			b.WriteRune(c)
		}
	}
	return b.String()
}
func (s *Store) exec(ctx context.Context, q string, args ...any) error {
	_, err := s.db.ExecContext(ctx, s.query(q), args...)
	return err
}
func (s *Store) affected(ctx context.Context, q string, args ...any) error {
	r, err := s.db.ExecContext(ctx, s.query(q), args...)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return sql.ErrNoRows
	}
	return nil
}
func (s *Store) InsertNetwork(ctx context.Context, n Network) error {
	return s.exec(ctx, `INSERT INTO networks(id,name,description,prefix,prefix6) VALUES(?,?,?,?,?)`, n.ID, n.Name, n.Description, n.Prefix, n.Prefix6)
}
func (s *Store) Network(ctx context.Context, id string) (Network, error) {
	var n Network
	err := s.db.QueryRowContext(ctx, s.query(`SELECT id,name,description,prefix,prefix6 FROM networks WHERE id=?`), id).Scan(&n.ID, &n.Name, &n.Description, &n.Prefix, &n.Prefix6)
	return n, err
}
func (s *Store) UpdateNetwork(ctx context.Context, n Network) error {
	return s.affected(ctx, `UPDATE networks SET name=?,description=?,prefix=?,prefix6=? WHERE id=?`, n.Name, n.Description, n.Prefix, n.Prefix6, n.ID)
}
func (s *Store) InsertDevice(ctx context.Context, d Device) error {
	return s.exec(ctx, `INSERT INTO devices(id,network_id,name,public_key,endpoint,ip,ip6,token_hash,owner,created,revoked,static) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, d.ID, d.NetworkID, d.Name, d.PublicKey, d.Endpoint, d.IP, d.IP6, d.TokenHash, d.Owner, d.Created.UTC().Format(time.RFC3339Nano), d.Revoked, d.Static)
}
func (s *Store) RevokeDevice(ctx context.Context, id, network string) error {
	return s.affected(ctx, `UPDATE devices SET revoked=true,token_hash='' WHERE id=? AND network_id=?`, id, network)
}
func (s *Store) InsertUser(ctx context.Context, u User) error {
	return s.exec(ctx, `INSERT INTO users(id,username,name,email,password_hash,source,disabled,version) VALUES(?,?,?,?,?,?,?,?)`, u.ID, u.Username, u.Name, u.Email, u.PasswordHash, u.Source, u.Disabled, u.Version)
}
func (s *Store) SetUserDisabled(ctx context.Context, id string, version int64, disabled bool) error {
	return s.affected(ctx, `UPDATE users SET disabled=?,version=version+1 WHERE id=? AND version=?`, disabled, id, version)
}
func (s *Store) ConsumeRecoveryCode(ctx context.Context, user, hash string) error {
	return s.affected(ctx, `DELETE FROM recovery_codes WHERE user_id=? AND code_hash=?`, user, hash)
}
func (s *Store) AppendAudit(ctx context.Context, a Audit) error {
	if err := s.affected(ctx, `UPDATE audit_cursor SET last_id=last_id+1 WHERE id=1`); err != nil {
		return err
	}
	return s.exec(ctx, `INSERT INTO audit_events(id,source,sequence,at,actor,action,target) SELECT last_id,?,?,?,?,?,? FROM audit_cursor WHERE id=1`, a.Source, a.Sequence, a.At.UTC().Format(time.RFC3339Nano), a.Actor, a.Action, a.Target)
}

// ErrCommitOutcomeUnknown indicates that the driver did not confirm commit.
// A disconnected server may have committed before the response was lost.
var ErrCommitOutcomeUnknown = errors.New("database commit outcome unconfirmed")

// WithinTx never publishes success before commit. A callback must use only
// the transaction-bound Store, not the original DB.
func WithinTx(ctx context.Context, db *sql.DB, dialect Dialect, fn func(*Store) error) error {
	if dialect != SQLite && dialect != Postgres {
		return errors.New("unsupported database dialect")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	s, err := New(tx, dialect)
	if err != nil {
		return err
	}
	if err = fn(s); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("%w: %w", ErrCommitOutcomeUnknown, err)
	}
	return nil
}

type ExecutionHost struct {
	ID, Name, TokenHash string
	Revoked             bool
}
type Workload struct {
	HostID, Name, DeploymentID, Runtime, DesiredState string
	Revision                                          int64
}

func (s *Store) InsertExecutionHost(ctx context.Context, h ExecutionHost) error {
	return s.exec(ctx, `INSERT INTO execution_hosts(id,name,token_hash,revoked) VALUES(?,?,?,?)`, h.ID, h.Name, h.TokenHash, h.Revoked)
}
func (s *Store) InsertWorkload(ctx context.Context, w Workload) error {
	return s.exec(ctx, `INSERT INTO execution_workloads(host_id,name,deployment_id,runtime,desired_state,revision) VALUES(?,?,?,?,?,?)`, w.HostID, w.Name, w.DeploymentID, w.Runtime, w.DesiredState, w.Revision)
}

// Compare the deployment and revision to avoid stale commands modifying replacements.
func (s *Store) SetWorkloadDesired(ctx context.Context, w Workload) error {
	return s.affected(ctx, `UPDATE execution_workloads SET desired_state=?,revision=revision+1 WHERE host_id=? AND name=? AND deployment_id=? AND revision=?`, w.DesiredState, w.HostID, w.Name, w.DeploymentID, w.Revision)
}
func (s *Store) InsertRecoveryCode(ctx context.Context, user, hash string) error {
	return s.exec(ctx, `INSERT INTO recovery_codes(user_id,code_hash) VALUES(?,?)`, user, hash)
}
func (s *Store) SetMFAStep(ctx context.Context, user string, step int64) error {
	return s.affected(ctx, `UPDATE mfa_credentials SET last_step=? WHERE user_id=? AND last_step<?`, step, user, step)
}

func (s *Store) checkOwner(ctx context.Context, owner string) error {
	if owner == "" {
		return nil
	}
	// The row lock fences any older controller after a replacement claims ownership.
	return s.affected(ctx, "UPDATE controller_installation SET owner=owner WHERE id=1 AND owner=?", owner)
}
