package discovery

import (
	"context"
	"errors"
	"fmt"
	"tunnelbun/internal/core"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// Proxy publishes only queried DNS-SD records from a previously authorised
// inventory. It never forwards incoming packets to the gateway or another LAN.
func Proxy(ctx context.Context, iface string, network string, inventory func() []core.Service, logf func(string, ...any)) error {
	i, e := net.InterfaceByName(iface)
	if e != nil || i.Flags&net.FlagUp == 0 || i.Flags&net.FlagMulticast == 0 || i.Flags&net.FlagLoopback != 0 {
		return fmt.Errorf("select an active multicast-capable LAN interface")
	}
	addrs, e := i.Addrs()
	if e != nil {
		return e
	}
	var prefixes []netip.Prefix
	for _, raw := range addrs {
		if p, e := netip.ParsePrefix(raw.String()); e == nil {
			prefixes = append(prefixes, p.Masked())
		}
	}
	if len(prefixes) == 0 {
		return fmt.Errorf("interface has no IP addresses")
	}
	type sock struct {
		c *net.UDPConn
		g *net.UDPAddr
	}
	var sockets []sock
	for _, v := range []struct{ network, ip string }{{"udp4", "224.0.0.251"}, {"udp6", "ff02::fb"}} {
		g := &net.UDPAddr{IP: net.ParseIP(v.ip), Port: 5353}
		if v.network == "udp6" {
			g.Zone = i.Name
		}
		c, e := net.ListenMulticastUDP(v.network, i, g)
		if e != nil {
			logf("mDNS %s: %v", v.network, e)
			continue
		}
		raw, e := c.SyscallConn()
		if e != nil {
			c.Close()
			continue
		}
		var se error
		controlErr := raw.Control(func(fd uintptr) {
			se = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, i.Name)
			if se != nil {
				return
			}
			if v.network == "udp4" {
				var local netip.Addr
				for _, p := range prefixes {
					if p.Addr().Is4() {
						for _, r := range addrs {
							a, _ := netip.ParsePrefix(r.String())
							if a.Addr().Is4() {
								local = a.Addr()
								break
							}
						}
						break
					}
				}
				if !local.IsValid() {
					se = errors.New("no IPv4 address")
					return
				}
				se = syscall.SetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, local.As4())
				if se == nil {
					se = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 255)
				}
				if se == nil {
					se = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 1)
					if se == nil {
						se = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, 255)
					}
				}
			} else {
				se = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_IF, i.Index)
				if se == nil {
					se = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_HOPS, 255)
				}
				if se == nil {
					se = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_LOOP, 1)
					if se == nil {
						se = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, 255)
					}
				}
			}
		})
		if controlErr != nil || se != nil {
			c.Close()
			logf("mDNS %s bind: %v %v", v.network, controlErr, se)
			continue
		}
		sockets = append(sockets, sock{c, g})
	}
	if len(sockets) == 0 {
		return fmt.Errorf("could not bind mDNS to selected interface")
	}
	defer func() {
		for _, s := range sockets {
			s.c.Close()
		}
	}()
	done := make(chan error, len(sockets))
	for _, s := range sockets {
		go func(s sock) {
			buf := make([]byte, 9001)
			last := time.Time{}
			for {
				if ctx.Err() != nil {
					done <- nil
					return
				}
				s.c.SetReadDeadline(time.Now().Add(time.Second))
				n, src, e := s.c.ReadFromUDPAddrPort(buf)
				if e != nil {
					if ne, ok := e.(net.Error); ok && ne.Timeout() {
						continue
					}
					done <- e
					return
				}
				if n > 9000 || src.Port() != 5353 || time.Since(last) < 250*time.Millisecond {
					continue
				}
				a := src.Addr().Unmap().WithZone("")
				local := false
				for _, p := range prefixes {
					if p.Contains(a) {
						local = true
						break
					}
				}
				if !local {
					continue
				}
				packets, qu := ResponsePackets(buf[:n], inventory(), network)
				if len(packets) == 0 {
					continue
				}
				last = time.Now()
				dest := s.g
				if qu {
					dest = net.UDPAddrFromAddrPort(src)
				}
				s.c.SetWriteDeadline(time.Now().Add(time.Second))
				for _, p := range packets {
					s.c.WriteToUDP(p, dest)
				}
			}
		}(s)
	}
	select {
	case <-ctx.Done():
		return nil
	case e := <-done:
		return e
	}
}
