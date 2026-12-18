//go:build linux

package core

import (
	"path/filepath"
	"testing"
)

func TestStateLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "data")
	f, e := LockState(p)
	if e != nil {
		t.Fatal(e)
	}
	if g, e := LockState(p); e == nil {
		g.Close()
		t.Fatal("second writer admitted")
	}
	f.Close()
	g, e := LockState(p)
	if e != nil {
		t.Fatal(e)
	}
	g.Close()
}
