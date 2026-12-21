package agent

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
	"tunnelbun/internal/core"
	"tunnelbun/internal/discovery"
)

func discoverLoop(ctx context.Context, cl *http.Client, s State, cfg core.Config, lan string, logf func(string, ...any)) {
	g := core.Gateway{Subnet: cfg.GatewaySubnet, Subnet6: cfg.GatewaySubnet6, Discovery: true}
	for ctx.Err() == nil {
		r, e := discovery.Scan(ctx, lan, g)
		if e != nil {
			r.Error = "LAN discovery unavailable; check gateway interface"
		}
		if ctx.Err() != nil {
			return
		}
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		var response struct{ OK bool }
		_, e = request(c, cl, "POST", s.Server+"/api/v1/nodes/"+s.ID+"/discovery", s.Token, r, &response)
		cancel()
		if e != nil {
			logf("discovery report: %v", e)
		}
		t := time.NewTimer(time.Minute)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}
func FetchDiscovery(ctx context.Context, s State) (core.DiscoveryReport, error) {
	var r core.DiscoveryReport
	cl, e := controllerHTTP(s)
	if e != nil {
		return r, e
	}
	_, e = request(ctx, cl, "GET", s.Server+"/api/v1/nodes/"+s.ID+"/discovery", s.Token, nil, &r)
	return r, e
}

// RunMDNSProxy is an explicit opt-in for a trusted remote LAN. Refreshing the
// authenticated inventory never grants routing permissions to other LAN hosts.
func RunMDNSProxy(ctx context.Context, s State, iface string, logf func(string, ...any)) error {
	if !ifaceRE.MatchString(iface) || iface == s.Interface {
		return fmt.Errorf("choose a trusted local LAN interface, not the WireGuard tunnel")
	}
	cfg, e := FetchConfig(ctx, s)
	if e != nil {
		return e
	}
	if !cfg.ViaGateway || cfg.Gateway {
		return fmt.Errorf("proxy requires a managed client of a gateway network")
	}
	var mu sync.RWMutex
	var records []core.Service
	var expires time.Time
	refresh := func() {
		c, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		r, e := FetchDiscovery(c, s)
		var found []core.Service
		if e == nil && !r.Observed.IsZero() && time.Since(r.Observed) < core.DiscoveryTTL {
			g := core.Gateway{Subnet: cfg.Subnet, Subnet6: cfg.Subnet6}
			for _, v := range r.Services {
				if v.Protocol == "mDNS" && core.ServiceAllowed(v, g) {
					found = append(found, v)
				}
			}
		}
		mu.Lock()
		records = found
		expires = time.Now().Add(15 * time.Second)
		mu.Unlock()
	}
	refresh()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				refresh()
			}
		}
	}()
	return discovery.Proxy(ctx, iface, cfg.Network, func() []core.Service {
		mu.RLock()
		defer mu.RUnlock()
		if time.Now().After(expires) {
			return nil
		}
		return records
	}, logf)
}

func startDiscovery(ctx context.Context, cl *http.Client, s State, cfg core.Config, lan string, logf func(string, ...any)) context.CancelFunc {
	dc, cancel := context.WithCancel(ctx)
	go discoverLoop(dc, cl, s, cfg, lan, logf)
	return cancel
}

// RunOverlayMDNS is an opt-in responder, not a generic multicast forwarder.
// Refresh controller access and service inventory together and expire quickly
// if either becomes unavailable. Only enrolled peer sources receive replies.
func RunOverlayMDNS(ctx context.Context, s State, logf func(string, ...any)) error {
	cfg, err := FetchConfig(ctx, s)
	if err != nil {
		return err
	}
	if !cfg.Gateway || !cfg.Discovery || cfg.AccessRestricted {
		return fmt.Errorf("overlay mDNS requires a discovery-enabled unrestricted gateway")
	}
	ok, err := owned(ctx, s)
	if err != nil || !ok {
		return fmt.Errorf("managed gateway tunnel is not ready")
	}
	// WireGuard interfaces normally lack IFF_MULTICAST. Opt in only on the
	// enrolled gateway and restore the flag when this responder exits.
	if iface, e := net.InterfaceByName(s.Interface); e == nil && iface.Flags&net.FlagMulticast == 0 {
		if _, e = ip(ctx, "link", "set", "dev", s.Interface, "multicast", "on"); e != nil {
			logf("could not enable multicast flag; direct unicast queries may still work")
		} else {
			defer func() {
				c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				if ok, _ := owned(c, s); ok {
					_, _ = ip(c, "link", "set", "dev", s.Interface, "multicast", "off")
				}
			}()
		}
	}
	var mu sync.RWMutex
	var records []core.Service
	peers := map[netip.Addr]bool{}
	var expires time.Time
	refresh := func() {
		c, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		current, e := FetchConfig(c, s)
		var found []core.Service
		allowed := map[netip.Addr]bool{}
		deadline := time.Now().Add(15 * time.Second)
		valid := e == nil && current.Gateway && current.Discovery && !current.AccessRestricted && current.Network == cfg.Network && current.IP == cfg.IP
		if valid {
			r, e := FetchDiscovery(c, s)
			if e == nil && !r.Observed.IsZero() && time.Since(r.Observed) < core.DiscoveryTTL && time.Now().After(r.Observed.Add(-time.Minute)) {
				if until := r.Observed.Add(core.DiscoveryTTL); until.Before(deadline) {
					deadline = until
				}
				g := core.Gateway{Subnet: current.GatewaySubnet, Subnet6: current.GatewaySubnet6, Discovery: true}
				for _, v := range r.Services {
					if v.Protocol == "mDNS" && core.ServiceAllowed(v, g) {
						found = append(found, v)
					}
				}
				for _, p := range current.Peers {
					if a, e := netip.ParseAddr(p.IP); e == nil {
						allowed[a] = true
					}
				}
			}
		}
		mu.Lock()
		records, peers, expires = found, allowed, deadline
		mu.Unlock()
	}
	refresh()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				refresh()
			}
		}
	}()
	return discovery.OverlayProxy(ctx, s.Interface, cfg.IP, cfg.Network, func(a netip.Addr) []core.Service {
		mu.RLock()
		defer mu.RUnlock()
		if time.Now().After(expires) || !peers[a] {
			return nil
		}
		return records
	}, logf)
}
