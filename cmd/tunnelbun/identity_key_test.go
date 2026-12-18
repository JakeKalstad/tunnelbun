package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIdentityKeyLifecycle(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.sqlite3")
	if _, e := identityCipher(p, false); e == nil {
		t.Fatal("missing key accepted")
	}
	if _, e := identityCipher(p, true); e != nil {
		t.Fatal(e)
	}
	before, e := os.ReadFile(p + ".identity-key")
	if e != nil {
		t.Fatal(e)
	}
	if _, e := identityCipher(p, true); e == nil {
		t.Fatal("orphan key overwritten")
	}
	if _, e := identityCipher(p, false); e != nil {
		t.Fatal(e)
	}
	after, _ := os.ReadFile(p + ".identity-key")
	if string(before) != string(after) {
		t.Fatal("key changed")
	}
	if e := os.Chmod(p+".identity-key", 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := identityCipher(p, false); e == nil {
		t.Fatal("public key file accepted")
	}
}
