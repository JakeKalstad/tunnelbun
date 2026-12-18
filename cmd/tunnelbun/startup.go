package main

import (
	"errors"
	"fmt"
	"os"
)

func privateExists(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return false, fmt.Errorf("unsafe controller state %s: expected private regular file", path)
	}
	return true, nil
}
