package identity

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSigningKeyRotation(t *testing.T) {
	s, p := setup(t)
	old := s.activeSigningKey()
	oldID := signingID(&old.PublicKey)
	jwt, e := p.sign(map[string]any{"sub": "test"})
	if e != nil {
		t.Fatal(e)
	}
	if e = s.RotateSigningKey("unknown"); e == nil {
		t.Fatal("unauthorized rotation")
	}
	if e = s.RotateSigningKey("admin"); e != nil {
		t.Fatal(e)
	}
	newID := signingID(&s.activeSigningKey().PublicKey)
	if oldID == newID {
		t.Fatal("no rotation")
	}
	s2, e := Open(s.path, "", "")
	if e != nil {
		t.Fatal(e)
	}
	keys := s2.verificationKeys(time.Now())
	if len(keys) != 2 || signingID(keys[0]) != newID || signingID(keys[1]) != oldID {
		t.Fatal("overlap missing after restart")
	}
	parts := strings.Split(jwt, ".")
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	sig, e := base64.RawURLEncoding.DecodeString(parts[2])
	if e != nil {
		t.Fatal(e)
	}
	if e = rsa.VerifyPKCS1v15(keys[1], crypto.SHA256, sum[:], sig); e != nil {
		t.Fatal(e)
	}
	next, e := p.sign(map[string]any{"sub": "test"})
	if e != nil {
		t.Fatal(e)
	}
	header, _ := base64.RawURLEncoding.DecodeString(strings.Split(next, ".")[0])
	var h map[string]string
	json.Unmarshal(header, &h)
	if h["kid"] != newID {
		t.Fatal("stale signing key")
	}
	if len(s2.verificationKeys(time.Now().Add(SigningOverlap+time.Minute))) != 1 {
		t.Fatal("expired key retained in JWKS")
	}
	if len(s2.Snapshot().Audit) == 0 || s2.Snapshot().Audit[len(s2.Snapshot().Audit)-1].Action != "oidc.signing-key.rotate" {
		t.Fatal("rotation not audited")
	}
}

func TestEmergencySigningRotation(t *testing.T) {
	s, _ := setup(t)
	if err := s.RotateSigningKey("admin"); err != nil {
		t.Fatal(err)
	}
	if err := s.EmergencyRotateSigningKey("unknown"); err == nil {
		t.Fatal("unauthorized emergency rotation")
	}
	old := signingID(&s.activeSigningKey().PublicKey)
	if err := s.EmergencyRotateSigningKey("admin"); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(s.path, "", "")
	if err != nil {
		t.Fatal(err)
	}
	keys := reopened.verificationKeys(time.Now())
	if len(keys) != 1 || signingID(keys[0]) == old {
		t.Fatal("revoked key retained")
	}
	audit := reopened.Snapshot().Audit
	if audit[len(audit)-1].Action != "oidc.signing-key.emergency-rotate" {
		t.Fatal("missing audit")
	}
}
