package core

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

var ErrConflict = errors.New("network conflict")
var networkIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,53}$`)

// Stable IDs map to identity groups; admins is reserved for the administrator group.
func ValidNetworkID(id string) bool { return id != "admins" && networkIDRE.MatchString(id) }

func PrivateIPv4(a netip.Addr) bool { return a.Is4() && a.IsPrivate() }
func ValidOverlay(s string) bool {
	p, e := netip.ParsePrefix(s)
	return e == nil && p == p.Masked() && PrivateIPv4(p.Addr()) && p.Bits() >= 16 && p.Bits() <= 30
}
func (n Network) Label() string {
	if n.Name != "" {
		return n.Name
	}
	return n.ID
}
func (n Network) AccessGroup() string { return "tunnelbun-" + n.ID }
func validNetworkText(n Network) bool {
	return len(n.Name) <= 100 && len(n.Description) <= 500 && !strings.ContainsAny(n.Name, "\r\n\x00") && !strings.ContainsRune(n.Description, 0)
}
func freePrefix(d *Data, id, prefix string) bool {
	p, e := netip.ParsePrefix(prefix)
	if e != nil || !ValidOverlay(prefix) {
		return false
	}
	for _, n := range d.Networks {
		if n.ID != id {
			q, e := netip.ParsePrefix(n.Prefix)
			if e != nil || p.Overlaps(q) {
				return false
			}
		}
	}
	for _, g := range d.Gateways {
		if g.Subnet != "" {
			q, e := netip.ParsePrefix(g.Subnet)
			if e != nil || p.Overlaps(q) {
				return false
			}
		}
	}
	return true
}
func (s *Store) CreateNetwork(n Network, actor string) error {
	n.Name = strings.TrimSpace(n.Name)
	n.Description = strings.TrimSpace(n.Description)
	n.Prefix = strings.TrimSpace(n.Prefix)
	if !ValidNetworkID(n.ID) || !validNetworkText(n) {
		return fmt.Errorf("%w: invalid network ID or metadata", ErrInvalid)
	}
	return s.change(func(d *Data) error {
		if _, ok := network(d, n.ID); ok || d.RetiredNetworks[n.ID] {
			return fmt.Errorf("%w: network ID already used", ErrConflict)
		}
		if n.Prefix == "" {
			for i := 1; i <= 254; i++ {
				candidate := fmt.Sprintf("10.203.%d.0/24", i)
				if freePrefix(d, n.ID, candidate) {
					n.Prefix = candidate
					break
				}
			}
			if n.Prefix == "" {
				return fmt.Errorf("%w: automatic address pool exhausted; specify a private CIDR", ErrFull)
			}
		}
		if !ValidOverlay(n.Prefix) {
			return fmt.Errorf("%w: use a canonical private IPv4 /16 through /30", ErrInvalid)
		}
		if !freePrefix(d, n.ID, n.Prefix) {
			return fmt.Errorf("%w: CIDR overlaps an overlay or advertised LAN", ErrConflict)
		}
		if n.Prefix6 == "" {
			var e error
			n.Prefix6, e = allocate6(d)
			if e != nil {
				return e
			}
		}
		if !freePrefix6(d, n.ID, n.Prefix6) {
			return fmt.Errorf("%w: invalid or overlapping IPv6 ULA /64", ErrConflict)
		}
		d.Networks = append(d.Networks, n)
		d.audit(actor, "network.create", n.ID)
		return nil
	})
}
func (s *Store) UpdateNetwork(n Network, actor string) error {
	n.Name = strings.TrimSpace(n.Name)
	n.Description = strings.TrimSpace(n.Description)
	n.Prefix = strings.TrimSpace(n.Prefix)
	if !validNetworkText(n) || !ValidOverlay(n.Prefix) {
		return fmt.Errorf("%w: invalid metadata or private IPv4 CIDR", ErrInvalid)
	}
	return s.change(func(d *Data) error {
		for i, old := range d.Networks {
			if old.ID != n.ID {
				continue
			}
			if n.Prefix6 == "" {
				n.Prefix6 = old.Prefix6
			}
			if !freePrefix6(d, n.ID, n.Prefix6) {
				return ErrConflict
			}
			if old.Prefix != n.Prefix || old.Prefix6 != n.Prefix6 {
				for _, v := range d.Nodes {
					if v.Network == n.ID {
						return fmt.Errorf("%w: CIDR is locked after first enrolment; create a new network to migrate", ErrConflict)
					}
				}
				if !freePrefix(d, n.ID, n.Prefix) {
					return fmt.Errorf("%w: CIDR overlaps an overlay or advertised LAN", ErrConflict)
				}
			}
			d.Networks[i] = n
			d.audit(actor, "network.update", n.ID)
			return nil
		}
		return fmt.Errorf("%w: unknown network", ErrInvalid)
	})
}
func (s *Store) DeleteNetwork(id, actor string) error {
	return s.change(func(d *Data) error { return retireNetworkData(d, id, actor) })
}

func retireNetworkData(d *Data, id, actor string) error {
	if _, ok := network(d, id); !ok {
		return fmt.Errorf("%w: unknown network", ErrInvalid)
	}
	for _, n := range d.Nodes {
		if n.Network == id && !n.Revoked {
			return fmt.Errorf("%w: revoke all active devices before deleting", ErrConflict)
		}
	}
	for i, n := range d.Networks {
		if n.ID == id {
			d.Networks = append(d.Networks[:i], d.Networks[i+1:]...)
			break
		}
	}
	for k, v := range d.Invites {
		if v.Network == id {
			delete(d.Invites, k)
		}
	}
	for h, k := range d.AutomationKeys {
		if k.Network == id {
			delete(d.AutomationKeys, h)
		}
	}
	delete(d.Gateways, id)
	delete(d.DNSPolicies, id)
	delete(d.AccessPolicies, id)
	if d.RetiredNetworks == nil {
		d.RetiredNetworks = map[string]bool{}
	}
	d.RetiredNetworks[id] = true
	d.audit(actor, "network.delete", id)
	return nil
}

// NetworkExists answers a common authorization query without copying devices,
// credentials, workloads or audit history.
func (s *Store) NetworkExists(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := network(&s.data, id)
	return ok
}

// NetworkRetired prevents re-creating access groups for permanently retired IDs.
func (s *Store) NetworkRetired(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.RetiredNetworks[id]
}
