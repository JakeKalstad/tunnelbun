//go:build linux

package discovery

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"tunnelbun/internal/core"
)

// OverlayProxy binds the responder only to the managed WireGuard interface.
// The caller supplies current authorized peer IPs and a fresh LAN inventory.
func OverlayProxy(ctx context.Context, iface, local, network string, inventory func(netip.Addr) []core.Service, logf func(string, ...any)) error {
	i, err := net.InterfaceByName(iface)
	if err != nil || i.Flags&net.FlagUp == 0 {
		return fmt.Errorf("managed WireGuard interface is not up")
	}
	ip, err := netip.ParseAddr(local)
	if err != nil || !ip.Is4() {
		return fmt.Errorf("overlay IPv4 address required")
	}
	lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var e error
		err := raw.Control(func(fd uintptr) {
			e = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
			if e == nil {
				e = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, 255)
			}
			if e == nil {
				e = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			}
		})
		if err != nil {
			return err
		}
		return e
	}}
	pc, err := lc.ListenPacket(ctx, "udp4", net.JoinHostPort(local, "5353"))
	if err != nil {
		return fmt.Errorf("bind overlay mDNS: %w", err)
	}
	unicast := pc.(*net.UDPConn)
	defer unicast.Close()
	// An optional group listener receives native multicast sent via an
	// explicitly configured 224.0.0.251/32 WireGuard route.
	group, err := net.ListenMulticastUDP("udp4", i, &net.UDPAddr{IP: net.ParseIP("224.0.0.251"), Port: 5353})
	if err == nil {
		raw, e := group.SyscallConn()
		if e == nil {
			var bindErr error
			e = raw.Control(func(fd uintptr) {
				bindErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
			})
			if e != nil || bindErr != nil {
				group.Close()
				group = nil
			}
		} else {
			group.Close()
			group = nil
		}
	} else {
		group = nil
	}
	if group == nil {
		logf("native group listener unavailable; explicit unicast mDNS remains available")
	} else {
		defer group.Close()
	}
	type item struct {
		c      *net.UDPConn
		direct bool
	}
	sockets := []item{{unicast, true}}
	if group != nil {
		sockets = append(sockets, item{group, false})
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, len(sockets))
	for _, sock := range sockets {
		go func(s item) {
			buf := make([]byte, 1233)
			last := time.Time{}
			for {
				if ctx.Err() != nil {
					done <- nil
					return
				}
				s.c.SetReadDeadline(time.Now().Add(time.Second))
				n, src, err := s.c.ReadFromUDPAddrPort(buf)
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						continue
					}
					done <- err
					return
				}
				if n > 1232 || src.Port() == 0 || time.Since(last) < 250*time.Millisecond {
					continue
				}
				records := inventory(src.Addr().Unmap())
				if len(records) == 0 {
					continue
				}
				packets := OverlayResponses(buf[:n], records, network, s.direct, src.Port() != 5353)
				if len(packets) == 0 {
					continue
				}
				last = time.Now()
				for _, p := range packets {
					unicast.SetWriteDeadline(time.Now().Add(time.Second))
					_, _ = unicast.WriteToUDPAddrPort(p, src)
				}
			}
		}(sock)
	}
	logf("overlay mDNS responder bound to %s:%d on %s (QU/legacy unicast replies)", local, 5353, iface)
	select {
	case <-ctx.Done():
		return nil
	case err := <-done:
		return err
	}
}
