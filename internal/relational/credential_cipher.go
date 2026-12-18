package relational

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
)

// CredentialCipher protects recoverable secrets at the database boundary.
// The key is independent of the database and never stored in SQL.
type CredentialCipher struct{ aead cipher.AEAD }

func NewCredentialCipher(key []byte) (*CredentialCipher, error) {
	if len(key) != 32 {
		return nil, errors.New("identity encryption key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &CredentialCipher{aead}, nil
}

const credentialPrefix = "tb1:"

func (c *CredentialCipher) seal(purpose, id string, plain []byte) ([]byte, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	b := c.aead.Seal(nonce, nonce, plain, []byte(purpose+"\x00"+id))
	return []byte(credentialPrefix + base64.RawStdEncoding.EncodeToString(b)), nil
}
func (c *CredentialCipher) open(purpose, id string, encoded []byte) ([]byte, error) {
	if len(encoded) < len(credentialPrefix) || string(encoded[:len(credentialPrefix)]) != credentialPrefix {
		return nil, errors.New("unencrypted identity credential; use fresh development state")
	}
	b, err := base64.RawStdEncoding.Strict().DecodeString(string(encoded[len(credentialPrefix):]))
	if err != nil || len(b) < c.aead.NonceSize()+c.aead.Overhead() {
		return nil, errors.New("invalid encrypted identity credential")
	}
	n := c.aead.NonceSize()
	plain, err := c.aead.Open(nil, b[:n], b[n:], []byte(purpose+"\x00"+id))
	if err != nil {
		return nil, errors.New("identity credential authentication failed")
	}
	return plain, nil
}

// Protect only changed SQL rows; comparisons operate on plaintext domain state.
func (c *CredentialCipher) protectRow(table string, row []any) ([]any, error) {
	if c == nil {
		return row, nil
	} // isolated repository test fixtures only
	switch table {
	case "mfa_credentials":
		out := append([]any(nil), row...)
		b, err := c.seal("mfa", row[0].(string), []byte(row[1].(string)))
		if err != nil {
			return nil, err
		}
		out[1] = string(b)
		return out, nil
	case "signing_keys":
		if row[2].(bool) {
			out := append([]any(nil), row...)
			b, err := c.seal("signing", row[0].(string), row[1].([]byte))
			if err != nil {
				return nil, err
			}
			out[1] = b
			return out, nil
		}
	}
	return row, nil
}
