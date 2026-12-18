package core

import (
	"crypto/rand"
	"fmt"
	"net/netip"
)

// Each network has a persisted, randomly allocated RFC 4193 locally assigned ULA /64.
func ValidOverlay6(s string) bool {
	p, e := netip.ParsePrefix(s)
	return e == nil && p == p.Masked() && p.Bits() == 64 && p.Addr().Is6() && p.Addr().As16()[0] == 0xfd
}
func ValidSubnet6(s string) bool {
	p, e := netip.ParsePrefix(s)
	if e != nil || p != p.Masked() || p.Bits() < 48 || p.Bits() > 128 || !p.Addr().Is6() || p.Addr().Is4In6() {
		return false
	}
	a := p.Addr()
	return a.As16()[0] == 0xfd || netip.MustParsePrefix("2000::/3").Contains(a)
}
func freePrefix6(d *Data, id, prefix string) bool {
	if !ValidOverlay6(prefix) {
		return false
	}
	p := netip.MustParsePrefix(prefix)
	for _, n := range d.Networks {
		if n.ID != id && n.Prefix6 != "" {
			q, e := netip.ParsePrefix(n.Prefix6)
			if e != nil || p.Overlaps(q) {
				return false
			}
		}
	}
	for _, g := range d.Gateways {
		if g.Subnet6 != "" {
			q, e := netip.ParsePrefix(g.Subnet6)
			if e != nil || p.Overlaps(q) {
				return false
			}
		}
	}
	return true
}
func allocate6(d *Data) (string, error) {
	for i := 0; i < 32; i++ {
		var b [16]byte
		b[0] = 0xfd
		if _, e := rand.Read(b[1:8]); e != nil {
			return "", e
		}
		p := netip.PrefixFrom(netip.AddrFrom16(b), 64).String()
		if freePrefix6(d, "", p) {
			return p, nil
		}
	}
	return "", ErrFull
}
func (s *Store) ensureIPv6() (bool, error) {
	dirty := false
	for i, n := range s.data.Networks {
		if n.Prefix6 == "" {
			p, e := allocate6(&s.data)
			if e != nil {
				return false, e
			}
			s.data.Networks[i].Prefix6 = p
			dirty = true
		}
	}
	for _, n := range s.data.Networks {
		if !freePrefix6(&s.data, n.ID, n.Prefix6) {
			return false, fmt.Errorf("invalid IPv6 network %s", n.ID)
		}
	}
	return dirty, nil
}

// Map unique IPv4 addresses into the low 32 bits of a network's ULA.
func OverlayIPv6(prefix, ip string) string {
	if !ValidOverlay6(prefix) {
		return ""
	}
	a, e := netip.ParseAddr(ip)
	if e != nil || !a.Is4() {
		return ""
	}
	b := netip.MustParsePrefix(prefix).Addr().As16()
	v := a.As4()
	copy(b[12:], v[:])
	return netip.AddrFrom16(b).String()
}
