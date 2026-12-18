package relational

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
)

type txMock struct {
	events     []string
	failCommit bool
	failExec   bool
	failPrefix string
	zeroPrefix string
}
type txConnector struct{ m *txMock }

func (c txConnector) Connect(context.Context) (driver.Conn, error) { return c.m, nil }
func (c txConnector) Driver() driver.Driver                        { return txDriver{c.m} }

type txDriver struct{ m *txMock }

func (d txDriver) Open(string) (driver.Conn, error)   { return d.m, nil }
func (m *txMock) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unexpected prepare") }
func (m *txMock) Close() error                        { return nil }
func (m *txMock) Begin() (driver.Tx, error)           { m.events = append(m.events, "begin"); return m, nil }
func (m *txMock) Commit() error {
	m.events = append(m.events, "commit")
	if m.failCommit {
		return errors.New("commit failed")
	}
	return nil
}
func (m *txMock) Rollback() error { m.events = append(m.events, "rollback"); return nil }
func (m *txMock) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	m.events = append(m.events, q)
	if m.failExec || (m.failPrefix != "" && strings.HasPrefix(q, m.failPrefix)) {
		return nil, errors.New("write failed")
	}
	if m.zeroPrefix != "" && strings.HasPrefix(q, m.zeroPrefix) {
		return driver.RowsAffected(0), nil
	}
	return driver.RowsAffected(1), nil
}
func TestPostgresTransactionBoundary(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		writeFail, commitFail bool
		last                  string
	}{{"success", false, false, "commit"}, {"write failure", true, false, "rollback"}, {"commit failure", false, true, "commit"}} {
		t.Run(tc.name, func(t *testing.T) {
			m := &txMock{failExec: tc.writeFail, failCommit: tc.commitFail}
			db := sql.OpenDB(txConnector{m})
			defer db.Close()
			err := WithinTx(context.Background(), db, Postgres, func(s *Store) error { return s.ConsumeRecoveryCode(context.Background(), "user", "hash") })
			if errors.Is(err, ErrCommitOutcomeUnknown) != tc.commitFail {
				t.Fatalf("unexpected commit outcome classification: %v", err)
			}
			if (err != nil) != (tc.writeFail || tc.commitFail) {
				t.Fatalf("unexpected error %v", err)
			}
			if len(m.events) != 3 || m.events[0] != "begin" || m.events[1] != "DELETE FROM recovery_codes WHERE user_id=$1 AND code_hash=$2" || m.events[2] != tc.last {
				t.Fatalf("unexpected transaction %v", m.events)
			}
		})
	}
}
func TestNoBackendFallback(t *testing.T) {
	if _, err := OpenRegistered(context.Background(), "unknown", "ignored"); err == nil {
		t.Fatal("accepted invalid backend")
	}
}
