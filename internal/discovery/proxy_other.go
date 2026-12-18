//go:build !linux

package discovery

import (
	"context"
	"fmt"
	"tunnelbun/internal/core"
)

func Proxy(context.Context, string, string, func() []core.Service, func(string, ...any)) error {
	return fmt.Errorf("mDNS proxy requires Linux")
}
