package identity

import (
	"testing"
	"time"
)

func TestTOTPVector(t *testing.T) {
	secret := mfaEncoding.EncodeToString([]byte("12345678901234567890"))
	if got := totp(secret, 1); got != "287082" {
		t.Fatal(got)
	}
	if _, ok := matchTOTP(secret, "287082", 1, time.Unix(59, 0)); ok {
		t.Fatal("replay accepted")
	}
}
func TestMFARecoverySingleUse(t *testing.T) {
	s, _ := setup(t)
	codes, hashes, e := recoveryCodes()
	if e != nil {
		t.Fatal(e)
	}
	e = s.change("admin", "test.enroll", "admin", func(d *data) error {
		u := d.Users["admin"]
		u.MFASecret = mfaEncoding.EncodeToString([]byte("12345678901234567890"))
		u.RecoveryHashes = hashes
		u.Version++
		d.Users[u.Username] = u
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	u, _ := s.User("admin")
	if e = s.consumeFactor(u, codes[0]); e != nil {
		t.Fatal(e)
	}
	if e = s.consumeFactor(u, codes[0]); e == nil {
		t.Fatal("recovery replay accepted")
	}
	if e = s.ResetAdminMFA("admin"); e != nil {
		t.Fatal(e)
	}
	u, _ = s.User("admin")
	if u.MFASecret != "" || len(u.RecoveryHashes) != 0 {
		t.Fatal("reset failed")
	}
}

func TestRevokeSessionsRequiresFreshFactorAndPersists(t *testing.T) {
	s, _ := setup(t)
	codes, hashes, err := recoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	err = s.change("admin", "test.enroll", "admin", func(d *data) error {
		u := d.Users["admin"]
		u.MFASecret = mfaEncoding.EncodeToString([]byte("12345678901234567890"))
		u.RecoveryHashes = hashes
		d.Users[u.Username] = u
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := s.User("admin")
	if err = s.revokeSessions(u, "wrong"); err == nil {
		t.Fatal("bad factor accepted")
	}
	if err = s.revokeSessions(u, codes[0]); err != nil {
		t.Fatal(err)
	}
	v, _ := s.User("admin")
	if v.Version != u.Version+1 || v.MFASecret != u.MFASecret || len(v.RecoveryHashes) != 9 {
		t.Fatal("revocation did not preserve MFA or consume recovery code")
	}
	if err = s.revokeSessions(u, codes[1]); err == nil {
		t.Fatal("stale session accepted")
	}
	if err = s.revokeSessions(v, codes[0]); err == nil {
		t.Fatal("replayed recovery code accepted")
	}
	if err = s.RevokeRestoredCredentials("admin"); err != nil {
		t.Fatal(err)
	}
	w, _ := s.User("admin")
	if w.Version != v.Version+1 || w.MFASecret != v.MFASecret || len(w.RecoveryHashes) != 0 {
		t.Fatal("restore recovery left stale credentials")
	}
	if len(s.d.RetiredKeys) != 0 {
		t.Fatal("retired signing keys remain")
	}
	if err = s.ResetAdminMFA("missing"); err == nil {
		t.Fatal("unknown user reset accepted")
	}
}
