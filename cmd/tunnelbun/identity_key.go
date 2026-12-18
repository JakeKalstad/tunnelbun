package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"tunnelbun/internal/core"
	"tunnelbun/internal/relational"
)

// The key is independent of the SQL database. Never regenerate on restart.
func identityCipher(state string, fresh bool) (*relational.CredentialCipher, error) {
	path := state + ".identity-key"
	exists, err := privateExists(path)
	if err != nil {
		return nil, err
	}
	if fresh {
		if exists {
			return nil, errors.New("orphaned identity encryption key; use a fresh development state directory")
		}
		key := make([]byte, 32)
		if _, err = rand.Read(key); err != nil {
			return nil, err
		}
		if err = core.Save(path, key); err != nil {
			return nil, err
		}
		return relational.NewCredentialCipher(key)
	}
	if !exists {
		return nil, errors.New("identity encryption key missing; restore the matching key or use fresh development state")
	}
	b, err := core.ReadPrivateState(path)
	if err != nil {
		return nil, err
	}
	var key []byte
	if len(b) > 128 || json.Unmarshal(b, &key) != nil {
		return nil, errors.New("invalid identity encryption key file")
	}
	return relational.NewCredentialCipher(key)
}
