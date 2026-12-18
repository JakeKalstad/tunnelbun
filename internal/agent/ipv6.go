package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"tunnelbun/internal/core"
	"net/netip"
)

func validateIPv6(c core.Config) error {
	if c.Prefix6 == "" {
		if c.IP6 != "" || c.Subnet6 != "" || c.GatewaySubnet6 != "" || c.DNS6 != "" {
			return fmt.Errorf("IPv6 policy without prefix")
		}
		for _, p := range c.Peers {
			if p.IP6 != "" {
				return fmt.Errorf("IPv6 peer without prefix")
			}
		}
		return nil
	}
	if !core.ValidOverlay6(c.Prefix6) || c.IP6 == "" || c.IP6 != core.OverlayIPv6(c.Prefix6, c.IP) {
		return fmt.Errorf("invalid assigned IPv6 address")
	}
	p := netip.MustParsePrefix(c.Prefix6)
	for _, v := range []string{c.Subnet6, c.GatewaySubnet6} {
		if v != "" && (!core.ValidSubnet6(v) || p.Overlaps(netip.MustParsePrefix(v))) {
			return fmt.Errorf("invalid IPv6 LAN")
		}
	}
	if (!c.Gateway && c.GatewaySubnet6 != "") || (!c.ViaGateway && (c.Subnet6 != "" || c.DNS6 != "")) || c.Discovery && (!c.Gateway || (c.GatewaySubnet == "" && c.GatewaySubnet6 == "")) {
		return fmt.Errorf("unexpected IPv6 or discovery policy")
	}
	if c.DNS6 != "" && (len(c.Peers) != 1 || c.DNS == "" || c.DNS6 != c.Peers[0].IP6) {
		return fmt.Errorf("invalid IPv6 DNS")
	}
	for _, v := range c.Peers {
		if v.IP6 == "" || v.IP6 != core.OverlayIPv6(c.Prefix6, v.IP) {
			return fmt.Errorf("invalid IPv6 peer")
		}
	}
	return nil
}
func checkRoutes6(ctx context.Context, c core.Config) error {
	b, e := ip(ctx, "-6", "-j", "route", "show", "table", "main")
	if e != nil {
		return e
	}
	var routes []struct {
		Dst string `json:"dst"`
	}
	if e = json.Unmarshal(b, &routes); e != nil {
		return e
	}
	p := netip.MustParsePrefix(c.Prefix6)
	for _, r := range routes {
		q, e := netip.ParsePrefix(r.Dst)
		if e != nil {
			a, e := netip.ParseAddr(r.Dst)
			if e != nil {
				continue
			}
			q = netip.PrefixFrom(a, 128)
		}
		if q.Bits() > 0 && (p.Overlaps(q) || (c.Subnet6 != "" && netip.MustParsePrefix(c.Subnet6).Overlaps(q))) {
			return fmt.Errorf("IPv6 overlay overlaps route %s", r.Dst)
		}
	}
	return nil
}
