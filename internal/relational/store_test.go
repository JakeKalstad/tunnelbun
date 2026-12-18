package relational

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"
)

type mockExecutor struct {
	query string
	args  []any
	rows  int64
	err   error
}

func (m *mockExecutor) ExecContext(_ context.Context, q string, args ...any) (sql.Result, error) {
	m.query = q
	m.args = args
	return driver.RowsAffected(m.rows), m.err
}
func (*mockExecutor) QueryRowContext(context.Context, string, ...any) *sql.Row {
	panic("unexpected query")
}
func TestDialectAndOptimisticUpdate(t *testing.T) {
	for _, d := range []Dialect{SQLite, Postgres} {
		t.Run(string(d), func(t *testing.T) {
			m := &mockExecutor{rows: 1}
			s, e := New(m, d)
			if e != nil {
				t.Fatal(e)
			}
			w := Workload{HostID: "h", Name: "agent", DeploymentID: "generation", DesiredState: "running", Revision: 4}
			if e = s.SetWorkloadDesired(context.Background(), w); e != nil {
				t.Fatal(e)
			}
			want := `UPDATE execution_workloads SET desired_state=?,revision=revision+1 WHERE host_id=? AND name=? AND deployment_id=? AND revision=?`
			if d == Postgres {
				want = `UPDATE execution_workloads SET desired_state=$1,revision=revision+1 WHERE host_id=$2 AND name=$3 AND deployment_id=$4 AND revision=$5`
			}
			if m.query != want || len(m.args) != 5 || m.args[3] != "generation" || m.args[4] != int64(4) {
				t.Fatalf("bad statement: %s %v", m.query, m.args)
			}
			m.rows = 0
			if e = s.SetWorkloadDesired(context.Background(), w); !errors.Is(e, sql.ErrNoRows) {
				t.Fatalf("stale update accepted: %v", e)
			}
			m.err = errors.New("database offline")
			if e = s.ConsumeRecoveryCode(context.Background(), "u", "hash"); !errors.Is(e, m.err) {
				t.Fatalf("failure lost: %v", e)
			}
		})
	}
}
func TestRejectUnsupportedDialect(t *testing.T) {
	if _, e := New(&mockExecutor{}, "unknown"); e == nil {
		t.Fatal("accepted unknown backend")
	}
}
