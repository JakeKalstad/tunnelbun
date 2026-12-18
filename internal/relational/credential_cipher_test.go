package relational

import (
	"bytes"
	"testing"
)

func TestCredentialEncryption(t *testing.T) {
	c, err := NewCredentialCipher(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewCredentialCipher(bytes.Repeat([]byte{2}, 32))
	plain := []byte("test-recoverable-secret")
	a, err := c.seal("mfa", "alice", plain)
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.seal("mfa", "alice", plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) || bytes.Contains(a, plain) {
		t.Fatal("unsafe encryption")
	}
	got, err := c.open("mfa", "alice", a)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatal("roundtrip", err)
	}
	for _, v := range []struct {
		c           *CredentialCipher
		purpose, id string
		data        []byte
	}{{other, "mfa", "alice", a}, {c, "mfa", "bob", a}, {c, "signing", "alice", a}, {c, "mfa", "alice", plain}, {c, "mfa", "alice", append(append([]byte(nil), a...), 'x')}} {
		if _, err := v.c.open(v.purpose, v.id, v.data); err == nil {
			t.Fatal("accepted invalid envelope")
		}
	}
	row := []any{"alice", string(plain), int64(0)}
	out, err := c.protectRow("mfa_credentials", row)
	if err != nil || out[1] == row[1] || row[1] != string(plain) {
		t.Fatal("row projection", err)
	}
	keyrow := []any{"key", plain, true, ""}
	out, err = c.protectRow("signing_keys", keyrow)
	if err != nil || bytes.Equal(out[1].([]byte), plain) {
		t.Fatal("private key projection", err)
	}
	keyrow[2] = false
	out, err = c.protectRow("signing_keys", keyrow)
	if err != nil || !bytes.Equal(out[1].([]byte), plain) {
		t.Fatal("public key changed", err)
	}
}
