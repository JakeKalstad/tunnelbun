package relational

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"tunnelbun/internal/core"
)

func TestBootstrapTransaction(t *testing.T) {
	for _, fail := range []bool{false, true} {
		m := &txMock{failCommit: fail}
		db := sql.OpenDB(txConnector{m})
		err := Bootstrap(context.Background(), db, Postgres, networkSample(), sampleIdentity(), "instance")
		db.Close()
		if (err != nil) != fail {
			t.Fatalf("bootstrap %v", err)
		}
		count := 0
		var network, identity, marker bool
		for _, q := range m.events {
			switch {
			case q == "begin":
				count++
			case strings.HasPrefix(q, "INSERT INTO network_repository_state"):
				network = true
			case strings.HasPrefix(q, "INSERT INTO identity_repository_state"):
				identity = true
			case strings.HasPrefix(q, "INSERT INTO controller_installation"):
				marker = true
			}
		}
		if count != 1 || !network || !identity || !marker || m.events[len(m.events)-1] != "commit" {
			t.Fatalf("bootstrap boundaries %v", m.events)
		}
	}
}
func TestBootstrapRollsBackOnDomainValidation(t *testing.T) {
	m := &txMock{}
	db := sql.OpenDB(txConnector{m})
	defer db.Close()
	n := networkSample()
	n.DNSPolicies = map[string]core.DNSPolicy{"home": {Block: []string{"same", "same"}}}
	if err := Bootstrap(context.Background(), db, Postgres, n, sampleIdentity(), "instance"); err == nil {
		t.Fatal("invalid state accepted")
	}
	if m.events[len(m.events)-1] != "rollback" {
		t.Fatal("bootstrap not rolled back")
	}
	for _, q := range m.events {
		if strings.HasPrefix(q, "INSERT INTO controller_installation") {
			t.Fatal("published incomplete bootstrap")
		}
	}
}
func TestClaimAndFencedCommit(t *testing.T) {
	m := &txMock{}
	db := sql.OpenDB(txConnector{m})
	defer db.Close()
	n, _, err := Claim(context.Background(), db, Postgres, "installation", "owner")
	if err != nil {
		t.Fatal(err)
	}
	if err = n.Commit(networkSample(), networkSample()); err != nil {
		t.Fatal(err)
	}
	if len(m.events) != 7 || m.events[1] != "UPDATE controller_installation SET owner=$1 WHERE id=1 AND instance=$2" || m.events[4] != "UPDATE controller_installation SET owner=owner WHERE id=1 AND owner=$1" {
		t.Fatalf("unexpected ownership transaction %v", m.events)
	}
	m.failExec = true
	if err = n.Commit(networkSample(), networkSample()); err == nil {
		t.Fatal("failed fence allowed mutation")
	}
	if m.events[len(m.events)-1] != "rollback" {
		t.Fatal("failed fence not rolled back")
	}
}

func TestCommitDomainsTransaction(t *testing.T) {
	for _, tc := range []struct {
		name, prefix, terminal string
		commitFailure          bool
	}{
		{"success", "", "commit", false},
		{"fence failure", "UPDATE controller_installation", "rollback", false},
		{"identity failure", "UPDATE users", "rollback", false},
		{"network failure after identity", "UPDATE devices", "rollback", false},
		{"commit failure", "", "commit", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &txMock{}
			db := sql.OpenDB(txConnector{m})
			defer db.Close()
			n, i, err := Claim(context.Background(), db, Postgres, "instance", "owner")
			if err != nil {
				t.Fatal(err)
			}
			m.events = nil
			m.failPrefix = tc.prefix
			m.failCommit = tc.commitFailure
			old, next := networkSample(), networkSample()
			node := next.Nodes["n"]
			node.Revoked = false
			next.Nodes["n"] = node
			oi, ni := sampleIdentity(), sampleIdentity()
			u := ni.Users["admin"]
			u.Disabled = true
			ni.Users["admin"] = u
			err = n.CommitDomains(i, old, next, oi, ni)
			if (err != nil) != (tc.prefix != "" || tc.commitFailure) {
				t.Fatal(err, m.events)
			}
			if m.events[0] != "begin" || m.events[len(m.events)-1] != tc.terminal {
				t.Fatal(m.events)
			}
			count := 0
			for _, q := range m.events {
				if q == "begin" {
					count++
				}
			}
			if count != 1 {
				t.Fatal(m.events)
			}
			if tc.prefix == "UPDATE devices" {
				found := false
				for _, q := range m.events {
					if strings.HasPrefix(q, "UPDATE users") {
						found = true
					}
				}
				if !found {
					t.Fatal("identity write not attempted", m.events)
				}
			}
		})
	}
}
