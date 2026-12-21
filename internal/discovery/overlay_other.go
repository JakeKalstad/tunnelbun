//go:build !linux

package discovery

import (
	"context"
	"fmt"
	"net/netip"
	"tunnelbun/internal/core"
)

func OverlayProxy(context.Context, string, string, string, func(netip.Addr) []core.Service, func(string, ...any)) error {
	return fmt.Errorf("overlay mDNS responder requires Linux")
}
