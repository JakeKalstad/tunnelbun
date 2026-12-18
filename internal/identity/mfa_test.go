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
