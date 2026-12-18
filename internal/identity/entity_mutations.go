package identity

import (
	"tunnelbun/internal/core"
	"strings"
	"time"
)

// FactorRepository commits exactly one verified factor and its audit event.
// previous identifies the credential version and replay state; removedHash is
// nonempty for a recovery code, otherwise nextStep is the accepted TOTP step.
type FactorRepository interface {
	CommitFactor(previous User, nextStep int64, removedHash string, event Event) error
}

func (s *Store) consumeFactorDirect(repo FactorRepository, expected User, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.d.Users[expected.Username]
	if !ok || !u.CanLogin() || u.Version != expected.Version || u.ID != expected.ID || u.MFASecret == "" {
		return ErrInvalid
	}
	next := u
	next.RecoveryHashes = append([]string(nil), u.RecoveryHashes...)
	if !applyFactor(&next, code) {
		return ErrInvalid
	}
	var removed string
	if len(next.RecoveryHashes) != len(u.RecoveryHashes) {
		removed = core.Hash(strings.ToLower(strings.TrimSpace(code)))
	}
	var seq uint64
	if l := len(s.d.Audit); l > 0 {
		seq = s.d.Audit[l-1].Sequence
	}
	event := Event{At: time.Now().UTC(), Actor: u.Username, Action: "mfa.verify", Target: u.Username, Sequence: seq + 1}
	if err := repo.CommitFactor(u, next.MFALast, removed, event); err != nil {
		return err
	}
	s.d.Users[u.Username] = next
	if len(s.d.Audit) >= 1000 {
		copy(s.d.Audit, s.d.Audit[len(s.d.Audit)-999:])
		s.d.Audit = s.d.Audit[:1000]
		s.d.Audit[999] = event
	} else {
		s.d.Audit = append(s.d.Audit, event)
	}
	return nil
}
