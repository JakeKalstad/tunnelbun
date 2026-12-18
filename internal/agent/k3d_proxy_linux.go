//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// RunK3DProxy forwards TCP (including Kubernetes TLS) without termination. It only
// listens on the enrolled WireGuard interface and connects to the same port on loopback.
// Docker never needs a published port on the mesh, avoiding gateway FORWARD/DNAT rules.
func RunK3DProxy(ctx context.Context, s State, expectedID, expectedIP string, port int, logf func(string, ...any)) error {
	if expectedID != s.ID || port < 1024 || port > 65535 {
		return errors.New("wrong selected agent or invalid API port")
	}
	c, e := FetchConfig(ctx, s)
	if e != nil {
		return e
	}
	if c.IP != expectedIP {
		return errors.New("overlay address changed; regenerate the cluster setup")
	}
	prefix, e := netip.ParsePrefix(c.Prefix)
	if e != nil {
		return e
	}
	addr, e := netip.ParseAddr(c.IP)
	if e != nil || !addr.Is4() || !prefix.Contains(addr) {
		return errors.New("invalid overlay address")
	}
	check := func() (int, error) {
		ok, e := owned(ctx, s)
		if e != nil {
			return 0, e
		}
		if !ok {
			return 0, errors.New("owned tunnel is not ready")
		}
		dev, e := net.InterfaceByName(s.Interface)
		if e != nil {
			return 0, e
		}
		if dev.Flags&net.FlagUp == 0 {
			return 0, errors.New("tunnel is down")
		}
		as, e := dev.Addrs()
		if e != nil {
			return 0, e
		}
		for _, a := range as {
			p, e := netip.ParsePrefix(a.String())
			if e == nil && p.Addr() == addr {
				return dev.Index, nil
			}
		}
		return 0, errors.New("overlay address missing from tunnel")
	}
	idx, e := check()
	if e != nil {
		return e
	}
	lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var sockErr error
		e := raw.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, s.Interface)
		})
		if e != nil {
			return e
		}
		return sockErr
	}}
	listener, e := lc.Listen(ctx, "tcp4", net.JoinHostPort(c.IP, strconv.Itoa(port)))
	if e != nil {
		return fmt.Errorf("bind API to mesh interface: %w", e)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer listener.Close()
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	logf("k3d API proxy listening on %s via %s; backend 127.0.0.1:%d", listener.Addr(), s.Interface, port)
	// A recreated WireGuard device has a new ifindex. Exit and let systemd rebind.
	health := make(chan error, 1)
	go func() {
		tick := time.NewTicker(10 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				cur, e := check()
				if e != nil || cur != idx {
					if e == nil {
						e = errors.New("tunnel recreated")
					}
					health <- e
					cancel()
					return
				}
			}
		}
	}()
	var wg sync.WaitGroup
	slots := make(chan struct{}, 64)
	defer func() { cancel(); wg.Wait() }()
	for {
		in, e := listener.Accept()
		if e != nil {
			select {
			case h := <-health:
				return h
			default:
			}
			if ctx.Err() != nil {
				return nil
			}
			return e
		}
		peer, ok := in.RemoteAddr().(*net.TCPAddr)
		if !ok || !prefix.Contains(peer.AddrPort().Addr().Unmap()) {
			in.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			in.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			defer in.Close()
			dial := net.Dialer{Timeout: 5 * time.Second}
			out, e := dial.DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if e != nil {
				return
			}
			defer out.Close()
			relayTCP(ctx, in, out)
		}()
	}
}

func relayTCP(ctx context.Context, a, b net.Conn) {
	stop := context.AfterFunc(ctx, func() { a.Close(); b.Close() })
	defer stop()
	var wg sync.WaitGroup
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, e := io.Copy(dst, src)
		if e != nil {
			a.Close()
			b.Close()
			return
		}
		if c, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = c.CloseWrite()
		} else {
			dst.Close()
		}
	}
	wg.Add(2)
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
}
