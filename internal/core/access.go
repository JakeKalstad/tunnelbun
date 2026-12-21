package core

import (
	"encoding/json"
	"fmt"
	"time"
)

// AccessPolicy is opt-in and only applies on a trusted, managed hub gateway.
// IDs, not user-supplied CIDRs, identify the two ends of a grant.
type AccessPolicy struct {
	Restricted bool
	Rules      []AccessRule
}
type AccessRule struct {
	Source, Destination, Protocol string
	Port                          int
}
type AccessGrant struct {
	Source, Source6, Destination, Destination6, Protocol string
	Port                                                 int
}

func GatewayPolicyRevision(d Data, net string) string {
	g := d.Gateways[net]
	p := d.AccessPolicies[net]
	if !p.Restricted {
		return GatewayRevision(g)
	}
	b, _ := json.Marshal(struct {
		Gateway Gateway
		Policy  AccessPolicy
		Grants  []AccessGrant
	}{g, p, accessGrants(d, net, p)})
	return Hash(string(b))
}
func accessGrants(d Data, net string, p AccessPolicy) []AccessGrant {
	out := []AccessGrant{}
	nw, ok := network(&d, net)
	if !ok {
		return out
	}
	for _, r := range p.Rules {
		a, aok := d.Nodes[r.Source]
		b, bok := d.Nodes[r.Destination]
		if !aok || !bok || a.Revoked || b.Revoked || a.Network != net || b.Network != net {
			continue
		}
		out = append(out, AccessGrant{a.IP, OverlayIPv6(nw.Prefix6, a.IP), b.IP, OverlayIPv6(nw.Prefix6, b.IP), r.Protocol, r.Port})
	}
	return out
}

func (s *Store) SetAccessPolicy(net, actor string, p AccessPolicy) error {
	// Validate under the same store lock as the persisted change; do not allow a
	// stale health report or a different gateway to authorize activation.
	return s.change(func(d *Data) error {
		return s.setAccessPolicyData(d, net, actor, p, "access.replace", net)
	})
}

// ChangeAccessRule performs an exact grant mutation against current state and
// records the directional grant in the same transaction. No policy is enabled
// or relaxed through this entry point.
func (s *Store) ChangeAccessRule(net, actor string, target AccessRule, add bool) error {
	return s.change(func(d *Data) error {
		p := d.AccessPolicies[net]
		if !p.Restricted {
			return ErrConflict
		}
		var rules []AccessRule
		found := false
		for _, r := range p.Rules {
			if r == target {
				found = true
				if !add {
					continue
				}
			}
			a, aok := d.Nodes[r.Source]
			b, bok := d.Nodes[r.Destination]
			if aok && bok && !a.Revoked && !b.Revoked {
				rules = append(rules, r)
			}
		}
		if add == found {
			return ErrInvalid
		}
		action := "access.remove"
		if add {
			rules = append(rules, target)
			action = "access.grant"
		}
		p.Rules = rules
		auditTarget := fmt.Sprintf("%s/%s/%s/%s/%d", net, target.Source, target.Destination, target.Protocol, target.Port)
		if !add {
			// Tightening authority must remain possible even when the old
			// gateway is lost or revoked. This only removes persisted rules.
			d.AccessPolicies[net] = p
			d.audit(actor, action, auditTarget)
			return nil
		}
		return s.setAccessPolicyData(d, net, actor, p, action, auditTarget)
	})
}

func (s *Store) setAccessPolicyData(d *Data, net, actor string, p AccessPolicy, action, auditTarget string) error {
	if _, ok := network(d, net); !ok {
		return ErrInvalid
	}
	if !p.Restricted {
		if len(p.Rules) != 0 {
			return ErrInvalid
		}
		delete(d.AccessPolicies, net)
		d.audit(actor, "access.disable", net)
		return nil
	}
	g := d.Gateways[net]
	h := s.health[g.NodeID]
	if !GatewayEligible(*d, net) || g.Subnet != "" || g.Subnet6 != "" || g.Discovery {
		return fmt.Errorf("%w: select a managed gateway without LAN routes or discovery", ErrConflict)
	}
	if !d.AccessPolicies[net].Restricted {
		// Do not silently convert networks with previously distributed peer keys.
		for _, n := range d.Nodes {
			if n.Network == net && n.ID != g.NodeID {
				return fmt.Errorf("%w: enable restrictions on a fresh network before enrolling any other devices", ErrConflict)
			}
		}
	}
	if !d.AccessPolicies[net].Restricted && (h.AccessPolicyVersion != 1 || !h.Firewall || !h.Tunnel || time.Since(h.Observed) > HealthTTL || h.Revision != GatewayPolicyRevision(*d, net)) {
		return fmt.Errorf("%w: upgrade and verify the gateway before enabling restricted access", ErrConflict)
	}
	if len(p.Rules) > 64 {
		return ErrInvalid
	}
	seen := map[AccessRule]bool{}
	for _, r := range p.Rules {
		a, aok := d.Nodes[r.Source]
		b, bok := d.Nodes[r.Destination]
		if !aok || !bok || a.Revoked || b.Revoked || a.Network != net || b.Network != net || r.Source == r.Destination || r.Source == g.NodeID || (r.Protocol != "tcp" && r.Protocol != "udp") || r.Port < 1 || r.Port > 65535 || (r.Destination == g.NodeID && r.Port == 53) || seen[r] {
			return fmt.Errorf("%w: choose distinct active devices in this network and a TCP/UDP port (1–65535); gateway cannot be the source; gateway port 53 is controlled by the DNS setting", ErrInvalid)
		}
		seen[r] = true
	}
	if d.AccessPolicies == nil {
		d.AccessPolicies = map[string]AccessPolicy{}
	}
	p.Rules = append([]AccessRule(nil), p.Rules...)
	d.AccessPolicies[net] = p
	d.audit(actor, action, auditTarget)
	return nil
}

// Reject malformed persisted grants before the controller starts. Revoked
// devices may remain as historical rule targets but never produce grants.
func validateStoredAccess(d Data) error {
	for id, p := range d.AccessPolicies {
		if _, ok := network(&d, id); !ok || !p.Restricted || len(p.Rules) > 64 {
			return fmt.Errorf("invalid stored access policy for %q", id)
		}
		g := d.Gateways[id]
		if g.Subnet != "" || g.Subnet6 != "" || g.Discovery {
			return fmt.Errorf("invalid stored restricted gateway for %q", id)
		}
		seen := map[AccessRule]bool{}
		for _, r := range p.Rules {
			a, aok := d.Nodes[r.Source]
			b, bok := d.Nodes[r.Destination]
			if !aok || !bok || a.Network != id || b.Network != id || r.Source == r.Destination || r.Source == g.NodeID || r.Port < 1 || r.Port > 65535 || (r.Protocol != "tcp" && r.Protocol != "udp") || seen[r] {
				return fmt.Errorf("invalid stored access rule for %q", id)
			}
			seen[r] = true
		}
	}
	return nil
}
