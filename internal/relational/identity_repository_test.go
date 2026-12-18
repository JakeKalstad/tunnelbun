package relational

import (
	"database/sql"
	"reflect"
	"strings"
	"testing"
	"time"

	"tunnelbun/internal/identity"
)

func sampleIdentity() identity.State {
	return identity.State{
		Users:  map[string]identity.User{"admin": {ID: "u", Username: "admin", Groups: []string{"admins"}, Version: 1, MFASecret: "secret", MFALast: 4, RecoveryHashes: []string{"one", "two"}}},
		Groups: map[string]identity.Group{"admins": {Name: "admins"}}, Key: []byte("private"),
	}
}
func TestIdentityRepositoryRecoveryTransaction(t *testing.T) {
	for _, fail := range []bool{false, true} {
		m := &txMock{failCommit: fail}
		db := sql.OpenDB(txConnector{m})
		r, _ := NewIdentityRepository(db, Postgres)
		prev, next := sampleIdentity(), sampleIdentity()
		u := next.Users["admin"]
		u.RecoveryHashes = []string{"two"}
		next.Users["admin"] = u
		next.Audit = []identity.Event{{Sequence: 1, At: time.Now(), Action: "recovery.consume"}}
		err := r.Commit(prev, next)
		db.Close()
		if (err != nil) != fail {
			t.Fatalf("commit: %v", err)
		}
		want := []string{"begin", "UPDATE identity_repository_state SET id=1 WHERE id=1", "DELETE FROM recovery_codes WHERE user_id=$1 AND code_hash=$2", "UPDATE audit_cursor SET last_id=last_id+1 WHERE id=1", "INSERT INTO audit_events(id,source,sequence,at,actor,action,target) SELECT last_id,$1,$2,$3,$4,$5,$6 FROM audit_cursor WHERE id=1", "commit"}
		if !reflect.DeepEqual(m.events, want) {
			t.Fatalf("unexpected writes %v", m.events)
		}
	}
}
func TestIdentityRepositoryKeyRotationOrder(t *testing.T) {
	m := &txMock{}
	db := sql.OpenDB(txConnector{m})
	defer db.Close()
	r, _ := NewIdentityRepository(db, Postgres)
	prev, next := sampleIdentity(), sampleIdentity()
	next.Key = []byte("new private")
	next.RetiredKeys = []identity.RetiredSigningKey{{Public: []byte("old public"), Until: time.Now().Add(time.Hour)}}
	if err := r.Commit(prev, next); err != nil {
		t.Fatal(err)
	}
	deleted, inserted := false, 0
	for _, q := range m.events {
		if strings.HasPrefix(q, "DELETE FROM signing_keys") {
			deleted = true
		}
		if strings.HasPrefix(q, "INSERT INTO signing_keys") {
			if !deleted {
				t.Fatal("new key inserted before old removed")
			}
			inserted++
		}
	}
	if !deleted || inserted != 2 {
		t.Fatalf("wrong rotation %v", m.events)
	}
}
func TestIdentityRepositoryWriteFailure(t *testing.T) {
	m := &txMock{failExec: true}
	db := sql.OpenDB(txConnector{m})
	defer db.Close()
	r, _ := NewIdentityRepository(db, Postgres)
	if err := r.Commit(sampleIdentity(), sampleIdentity()); err == nil {
		t.Fatal("missing failure")
	}
	if got := m.events[len(m.events)-1]; got != "rollback" {
		t.Fatalf("expected rollback, got %s", got)
	}
}
func TestIdentityRepositoryRejectsAuditGap(t *testing.T) {
	m := &txMock{}
	db := sql.OpenDB(txConnector{m})
	defer db.Close()
	r, _ := NewIdentityRepository(db, Postgres)
	prev, next := sampleIdentity(), sampleIdentity()
	next.Audit = []identity.Event{{Sequence: 2}}
	if err := r.Commit(prev, next); err == nil {
		t.Fatal("accepted audit gap")
	}
	if m.events[len(m.events)-1] != "rollback" {
		t.Fatal(m.events)
	}
}
