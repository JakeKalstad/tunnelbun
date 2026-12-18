//go:build !linux

package core

import (
	"fmt"
	"os"
)

func LockState(path string) (*os.File, error) {
	return nil, fmt.Errorf("state locking currently requires Linux: %s", path)
}
