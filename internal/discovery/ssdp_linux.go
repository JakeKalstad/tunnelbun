package discovery

import (
	"context"
	"fmt"
	"tunnelbun/internal/core"
	"net"
	"net/netip"
	"syscall"
	"time"
)

func scanSSDPSocket(ctx context.Context, i *net.Interface, a netip.Addr, g core.Gateway) []core.Service {
	network, group, host := "udp4", "239.255.255.250", "239.255.255.250:1900"
	if a.Is6() {
		network, group, host = "udp6", "ff02::c", "[ff02::c]:1900"
	}
	c, e := net.ListenUDP(network, &net.UDPAddr{IP: net.IP(a.AsSlice())})
	if e != nil {
		return nil
	}
	defer c.Close()
	raw, e := c.SyscallConn()
	if e != nil {
		return nil
	}
	var se error
	raw.Control(func(fd uintptr) {
		if a.Is4() {
			se = syscall.SetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, a.As4())
			if se == nil {
				se = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 1)
			}
		} else {
			se = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_IF, i.Index)
			if se == nil {
				se = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_HOPS, 1)
			}
		}
	})
	if se != nil {
		return nil
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	dst := &net.UDPAddr{IP: net.ParseIP(group), Port: 1900}
	if a.Is6() {
		dst.Zone = i.Name
	}
	for _, st := range []string{"urn:schemas-upnp-org:device:MediaRenderer:1", "urn:schemas-upnp-org:device:MediaServer:1", "urn:dial-multiscreen-org:service:dial:1"} {
		msg := fmt.Sprintf("M-SEARCH * HTTP/1.1\r\nHOST: %s\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: %s\r\n\r\n", host, st)
		c.WriteToUDP([]byte(msg), dst)
	}
	var out []core.Service
	buf := make([]byte, 8193)
	for len(out) < core.MaxServices {
		n, src, e := c.ReadFromUDPAddrPort(buf)
		if e != nil {
			break
		}
		if v, ok := ParseSSDP(string(buf[:n]), src.Addr().Unmap(), g); ok {
			out = append(out, v)
		}
	}
	return out
}
