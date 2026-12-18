//go:build !linux

package agent

import (
	"context"
	"errors"
)

func RunK3DProxy(context.Context, State, string, string, int, func(string, ...any)) error {
	return errors.New("k3d mesh API proxy requires Linux")
}
