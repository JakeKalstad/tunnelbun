//go:build !linux

package discovery

import (
	"context"
	"tunnelbun/internal/core"
	"net"
	"net/netip"
)

func scanSSDPSocket(context.Context, *net.Interface, netip.Addr, core.Gateway) []core.Service {
	return nil
}
