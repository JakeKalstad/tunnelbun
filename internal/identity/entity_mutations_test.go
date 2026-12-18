package identity

import (
	"errors"
	"tunnelbun/internal/core"
	"testing"
	"time"
)

type directFactorRepo struct {
	core.StateRepository[State]
	fail  error
	calls int
	hash  string
	step  int64
	event Event
}

func (r *directFactorRepo) CommitFactor(_ User, step int64, hash string, event Event) error {
	r.calls++
	if r.fail != nil {
		return r.fail
	}
	r.hash, r.step, r.event = hash, step, event
	return nil
}
func TestDirectFactorPublication(t *testing.T) {
	s, _ := setup(t)
	codes, hashes, err := recoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.change("admin", "test.enroll", "admin", func(d *data) error {
		u := d.Users["admin"]
		u.MFASecret = mfaEncoding.EncodeToString([]byte("12345678901234567890"))
		u.RecoveryHashes = hashes
		d.Users[u.Username] = u
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	repo := &directFactorRepo{StateRepository: s.repository, fail: errors.New("injected")}
	s.repository = repo
	u, _ := s.User("admin")
	seq := s.d.Audit[len(s.d.Audit)-1].Sequence
	if err = s.consumeFactor(u, codes[0]); !errors.Is(err, repo.fail) {
		t.Fatal(err)
	}
	if current, _ := s.User("admin"); len(current.RecoveryHashes) != 10 {
		t.Fatal("failed transaction consumed code")
	}
	if s.d.Audit[len(s.d.Audit)-1].Sequence != seq {
		t.Fatal("failed audit published")
	}
	repo.fail = nil
	if err = s.consumeFactor(u, codes[0]); err != nil {
		t.Fatal(err)
	}
	if repo.hash != hashes[0] || repo.event.Sequence != seq+1 {
		t.Fatal("wrong targeted recovery mutation")
	}
	if err = s.consumeFactor(u, codes[0]); err == nil {
		t.Fatal("recovery replay accepted")
	}
	step := time.Now().Unix() / 30
	code := totp(u.MFASecret, step)
	if err = s.consumeFactor(u, code); err != nil {
		t.Fatal(err)
	}
	if repo.step != step || repo.hash != "" {
		t.Fatal("wrong targeted TOTP mutation")
	}
	if err = s.consumeFactor(u, code); err == nil {
		t.Fatal("TOTP replay accepted")
	}
	if repo.calls != 3 {
		t.Fatal(repo.calls)
	}
}

func TestStagedIdentityAuditRetainedUntilCommit(t *testing.T) {
	s, _ := setup(t)
	err := s.AtomicChange(func(st *Store) error {
		for j := 0; j < 1100; j++ {
			if e := st.change("admin", "test.batch", "admin", func(*data) error { return nil }); e != nil {
				return e
			}
		}
		return nil
	}, func(old, next State) error {
		if len(next.Audit) != 1100 || next.Audit[0].Sequence != 1 || next.Audit[1099].Sequence != 1100 {
			t.Fatal("staged audit truncated before commit")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.d.Audit) != 1000 || s.d.Audit[0].Sequence != 101 || s.d.Audit[999].Sequence != 1100 {
		t.Fatal("published audit history not bounded")
	}
}
