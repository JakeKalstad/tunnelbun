//go:build linux

package core

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// LockState serializes writers/processes sharing the same trusted local state.
// Lock files remain on disk; the kernel releases the advisory lock on exit.
func LockState(path string) (*os.File, error) {
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return nil, e
	}
	f, e := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return nil, e
	}
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		f.Close()
		return nil, fmt.Errorf("invalid private state lock %s", path)
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, fmt.Errorf("state already in use or cannot be locked (%s): %w", path, e)
	}
	return f, nil
}
