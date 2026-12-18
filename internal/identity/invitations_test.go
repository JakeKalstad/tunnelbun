package identity

import (
	"errors"
	"tunnelbun/internal/core"
	"sync"
	"testing"
	"time"
)

func TestInvitationAtomicity(t *testing.T) {
	s, _ := setup(t)
	if _, e := s.CreateInvitation("admin", "admins", "", time.Hour); e == nil {
		t.Fatal("administrator group grant")
	}
	if _, e := s.CreateInvitation("admin", "office", "", time.Second); e == nil {
		t.Fatal("invalid expiry")
	}
	raw, e := s.CreateInvitation("admin", "office", "", time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, name := range []string{"alice", "bob"} {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			_, e := s.RedeemInvitation(raw, name, name, "a-long-test-password", false, 0)
			results <- e
		}(name)
	}
	wg.Wait()
	close(results)
	success := 0
	for e := range results {
		if e == nil {
			success++
		} else if !errors.Is(e, ErrInvitation) {
			t.Fatal(e)
		}
	}
	if success != 1 {
		t.Fatal(success)
	}
	if _, ok := s.Invitation(raw); ok {
		t.Fatal("reusable invitation")
	}
	count := 0
	for _, name := range []string{"alice", "bob"} {
		if u, ok := s.User(name); ok {
			count++
			if u.Admin() || !contains(u.Groups, "tunnelbun-office") {
				t.Fatal(u.Groups)
			}
		}
	}
	if count != 1 {
		t.Fatal(count)
	}
	raw, e = s.CreateInvitation("admin", "office", "", time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	s.mu.Lock()
	v := s.d.Invitations[core.Hash(raw)]
	v.Expires = time.Now().Add(-time.Second)
	s.d.Invitations[v.ID] = v
	s.mu.Unlock()
	if _, e = s.RedeemInvitation(raw, "charlie", "", "a-long-test-password", false, 0); !errors.Is(e, ErrInvitation) {
		t.Fatal("expired redeemed", e)
	}
	raw, e = s.CreateInvitation("admin", "office", "", time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.DeleteGroup("admin", "tunnelbun-office"); e != nil {
		t.Fatal(e)
	}
	if e = s.AddGroup("admin", "tunnelbun-office", ""); e != nil {
		t.Fatal(e)
	}
	if _, ok := s.Invitation(raw); ok {
		t.Fatal("group deletion reactivated invite")
	}
}
