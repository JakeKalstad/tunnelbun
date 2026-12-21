package identity

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"time"
)

// Keep previous public keys for a generous verification/cache overlap.
const SigningOverlap = 24 * time.Hour
const maxRetiredKeys = 8

type RetiredSigningKey struct {
	Public []byte
	Until  time.Time
}

type retiredSigningKey = RetiredSigningKey

func signingID(key *rsa.PublicKey) string {
	sum := sha256.Sum256(key.N.Bytes())
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
func validateRetiredKeys(keys []retiredSigningKey, active *rsa.PrivateKey) error {
	if len(keys) > maxRetiredKeys {
		return ErrInvalid
	}
	seen := map[string]bool{signingID(&active.PublicKey): true}
	for _, r := range keys {
		key, e := x509.ParsePKCS1PublicKey(r.Public)
		if e != nil || key.N.BitLen() < 2048 || r.Until.IsZero() {
			return ErrInvalid
		}
		id := signingID(key)
		if seen[id] {
			return ErrInvalid
		}
		seen[id] = true
	}
	return nil
}

// RotateSigningKey is exposed only as a locked offline operation. It commits
// the active private key and previous public key in one identity transaction.
func (s *Store) RotateSigningKey(actor string) error { return s.rotateSigningKey(actor, false) }

// EmergencyRotateSigningKey removes all prior verification keys. Offline only.
func (s *Store) EmergencyRotateSigningKey(actor string) error { return s.rotateSigningKey(actor, true) }

func (s *Store) rotateSigningKey(actor string, emergency bool) error {
	u, ok := s.User(actor)
	if !ok || !u.Admin() || !u.CanLogin() {
		return ErrInvalid
	}
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		return e
	}
	action := "oidc.signing-key.rotate"
	if emergency {
		action = "oidc.signing-key.emergency-rotate"
	}
	return s.change(actor, action, signingID(&key.PublicKey), func(d *data) error {
		if emergency {
			d.RetiredKeys = nil
			d.Key = x509.MarshalPKCS1PrivateKey(key)
			return nil
		}
		now := time.Now().UTC()
		old, e := x509.ParsePKCS1PrivateKey(d.Key)
		if e != nil {
			return e
		}
		kept := make([]retiredSigningKey, 0, len(d.RetiredKeys)+1)
		for _, r := range d.RetiredKeys {
			if now.Before(r.Until) {
				kept = append(kept, r)
			}
		}
		if len(kept) >= maxRetiredKeys {
			return errors.New("too many unexpired OIDC verification keys; wait for overlap expiration")
		}
		d.RetiredKeys = append(kept, retiredSigningKey{x509.MarshalPKCS1PublicKey(&old.PublicKey), now.Add(SigningOverlap)})
		d.Key = x509.MarshalPKCS1PrivateKey(key)
		return nil
	})
}
func (s *Store) activeSigningKey() *rsa.PrivateKey { s.mu.RLock(); defer s.mu.RUnlock(); return s.key }
func (s *Store) verificationKeys(now time.Time) []*rsa.PublicKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	keys := []*rsa.PublicKey{&s.key.PublicKey}
	for _, r := range s.d.RetiredKeys {
		if now.Before(r.Until) {
			key, e := x509.ParsePKCS1PublicKey(r.Public)
			if e == nil {
				keys = append(keys, key)
			}
		}
	}
	return keys
}

// RevokeRestoredCredentials is an offline post-restore operation. Keep enrolled
// authenticators and passwords, but never trust restored one-time recovery codes,
// pending invitations or signing keys.
func (s *Store) RevokeRestoredCredentials(actor string) error {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return err
	}
	return s.change(actor, "identity.restore-revoke", signingID(&key.PublicKey), func(d *data) error {
		for name, u := range d.Users {
			u.Version++
			u.RecoveryHashes = nil
			d.Users[name] = u
		}
		for id, invitation := range d.Invitations {
			if invitation.Pending() {
				invitation.Revoked = true
				d.Invitations[id] = invitation
			}
		}
		d.RetiredKeys = nil
		d.Key = x509.MarshalPKCS1PrivateKey(key)
		return nil
	})
}
