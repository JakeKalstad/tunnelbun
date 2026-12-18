package relational

import (
	"database/sql"
	"errors"
	"tunnelbun/internal/core"
	"tunnelbun/internal/identity"
	"strings"
	"testing"
)

func TestTargetedTransactions(t *testing.T) {
	for _, operation := range []string{"device", "recovery", "totp"} {
		for _, failure := range []string{"", "INSERT INTO audit_events", "commit"} {
			t.Run(operation+"/"+failure, func(t *testing.T) {
				m := &txMock{failPrefix: failure, failCommit: failure == "commit"}
				db := sql.OpenDB(txConnector{m})
				defer db.Close()
				n, _ := NewNetworkRepository(db, Postgres)
				i, _ := NewIdentityRepository(db, Postgres)
				n.owner, i.owner = "owner", "owner"
				unknown := false
				hook := func(error) { unknown = true }
				n.OnUnknownCommit(hook)
				i.OnUnknownCommit(hook)
				var err error
				var want string
				switch operation {
				case "device":
					err = n.CommitDeviceRevocation(core.Node{ID: "n", Network: "home", TokenHash: "hash"}, true, core.Audit{Sequence: 1})
					want = "UPDATE devices SET revoked=true,token_hash=''"
				case "recovery":
					err = i.CommitFactor(sampleIdentity().Users["admin"], 4, "one", identity.Event{Sequence: 1})
					want = "DELETE FROM recovery_codes"
				case "totp":
					err = i.CommitFactor(sampleIdentity().Users["admin"], 5, "", identity.Event{Sequence: 1})
					want = "UPDATE mfa_credentials SET last_step="
				}
				if (err != nil) != (failure != "") || unknown != (failure == "commit") || errors.Is(err, ErrCommitOutcomeUnknown) != unknown {
					t.Fatal(err, unknown)
				}
				found := false
				for _, q := range m.events {
					if strings.HasPrefix(q, want) {
						found = true
					}
					if strings.Contains(q, "repository_state") {
						t.Fatal("unexpected snapshot transaction")
					}
				}
				if !found || !strings.Contains(m.events[1], "controller_installation") {
					t.Fatal(m.events)
				}
				terminal := "commit"
				if failure == "INSERT INTO audit_events" {
					terminal = "rollback"
				}
				if m.events[len(m.events)-1] != terminal {
					t.Fatal(m.events)
				}
			})
		}
	}
}
func TestIndependentCommitUncertainty(t *testing.T) {
	m := &txMock{failCommit: true}
	db := sql.OpenDB(txConnector{m})
	defer db.Close()
	n, _ := NewNetworkRepository(db, Postgres)
	i, _ := NewIdentityRepository(db, Postgres)
	calls := 0
	hook := func(error) { calls++ }
	n.OnUnknownCommit(hook)
	i.OnUnknownCommit(hook)
	if err := n.Commit(networkSample(), networkSample()); !errors.Is(err, ErrCommitOutcomeUnknown) {
		t.Fatal(err)
	}
	if err := i.Commit(sampleIdentity(), sampleIdentity()); !errors.Is(err, ErrCommitOutcomeUnknown) {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatal(calls)
	}
}

func TestTargetedMutationRejectsMissingOrStaleRows(t *testing.T) {
	for _, prefix := range []string{"UPDATE users", "DELETE FROM recovery_codes", "UPDATE mfa_credentials", "UPDATE devices", "DELETE FROM network_gateways"} {
		t.Run(prefix, func(t *testing.T) {
			m := &txMock{zeroPrefix: prefix}
			db := sql.OpenDB(txConnector{m})
			defer db.Close()
			n, _ := NewNetworkRepository(db, Postgres)
			i, _ := NewIdentityRepository(db, Postgres)
			var err error
			switch prefix {
			case "UPDATE devices", "DELETE FROM network_gateways":
				err = n.CommitDeviceRevocation(core.Node{ID: "n", Network: "home"}, true, core.Audit{Sequence: 1})
			case "UPDATE mfa_credentials":
				err = i.CommitFactor(sampleIdentity().Users["admin"], 5, "", identity.Event{Sequence: 1})
			default:
				err = i.CommitFactor(sampleIdentity().Users["admin"], 4, "one", identity.Event{Sequence: 1})
			}
			if !errors.Is(err, sql.ErrNoRows) || m.events[len(m.events)-1] != "rollback" {
				t.Fatal(err, m.events)
			}
			for _, q := range m.events {
				if strings.Contains(q, "audit_cursor") {
					t.Fatal("stale write reached audit")
				}
			}
		})
	}
}
