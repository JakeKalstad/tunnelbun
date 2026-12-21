package core

import (
	"encoding/json"
	"net/netip"
	"strings"
	"time"
)

const HealthTTL = 45 * time.Second

// Host health is an authenticated agent observation, not a remote reachability test.
// Reports are volatile, bounded, and never contain secrets or routing credentials.
type LANHint struct{ Interface, Prefix, Address string }
type PeerHealth struct {
	ID     string
	Latest int64
	RX, TX uint64
}
type Health struct {
	Revision                                                    string
	AccessPolicyVersion                                         int
	ListenPort                                                  int
	Tunnel, Firewall, Forward4, Forward6, DNS4, DNS6, Handshake bool
	LAN                                                         []LANHint
	Peers                                                       []PeerHealth
	Error                                                       string
	Observed                                                    time.Time
}

func GatewayRevision(g Gateway) string { b, _ := json.Marshal(g); return Hash(string(b)) }
func (s *Store) ReportHealth(id, token string, h Health) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.data.Nodes[id]
	if !ok || n.Revoked || n.Static || token == "" || n.TokenHash != Hash(token) {
		return ErrDenied
	}
	if h.ListenPort < 0 || h.ListenPort > 65535 || len(h.LAN) > 32 || len(h.Peers) > 128 || len(h.Revision) > 64 || !cleanDiscoveryText(h.Error, 256) {
		return ErrInvalid
	}
	for _, v := range h.LAN {
		if !ValidName(v.Interface) || len(v.Interface) > 15 || (!ValidSubnet(v.Prefix) && !ValidSubnet6(v.Prefix)) {
			return ErrInvalid
		}
		if v.Address != "" {
			a, e := netip.ParseAddr(v.Address)
			p, _ := netip.ParsePrefix(v.Prefix)
			if e != nil || !a.IsGlobalUnicast() || a.Is4In6() || a.Zone() != "" || !p.Contains(a) {
				return ErrInvalid
			}
		}
	}
	seenPeers := map[string]bool{}
	for _, p := range h.Peers {
		peer, exists := s.data.Nodes[p.ID]
		if !exists || peer.Revoked || peer.Network != n.Network || p.ID == id || seenPeers[p.ID] || p.Latest < 0 || p.Latest > time.Now().Add(time.Minute).Unix() {
			return ErrInvalid
		}
		seenPeers[p.ID] = true
	}

	if g := s.data.Gateways[n.Network]; g.NodeID == id && h.Revision != "" && h.Revision != GatewayPolicyRevision(s.data, n.Network) {
		return ErrConflict
	}
	if s.health == nil {
		s.health = map[string]Health{}
	}
	now := time.Now().UTC()
	// Expiry is still enforced on every read. Sweep only periodically,
	// not once per device report (which otherwise becomes quadratic).
	if now.Sub(s.lastHealthSweep) >= HealthTTL {
		for id, old := range s.health {
			if now.Sub(old.Observed) > HealthTTL {
				delete(s.health, id)
			}
		}
		s.lastHealthSweep = now
	}
	if old, ok := s.health[id]; ok && now.Sub(old.Observed) < time.Second {
		return ErrInvalid
	}
	h.Observed = now
	h.LAN = append([]LANHint(nil), h.LAN...)
	h.Peers = append([]PeerHealth(nil), h.Peers...)
	s.health[id] = h
	return nil
}
func (s *Store) Health(id string) Health {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.data.Nodes[id]
	if !ok || n.Revoked || n.Static {
		return Health{}
	}
	h := s.health[id]
	if time.Since(h.Observed) > HealthTTL {
		return Health{}
	}
	h.LAN = append([]LANHint(nil), h.LAN...)
	h.Peers = append([]PeerHealth(nil), h.Peers...)
	return h
}

// GatewayEligible checks configuration only. It does not imply UDP reachability.
func GatewayEligible(d Data, net string) bool {
	g := d.Gateways[net]
	n, ok := d.Nodes[g.NodeID]
	return ok && n.Network == net && !n.Revoked && !n.Static && n.Endpoint != "" && ValidEndpoint(n.Endpoint)
}
func ValidLANHint(prefix string) bool {
	p, e := netip.ParsePrefix(prefix)
	return e == nil && p == p.Masked() && (ValidSubnet(prefix) || ValidSubnet6(prefix))
}

// SetEndpoint is an explicit admin action; existing exported clients may need a new config.
func (s *Store) SetEndpoint(networkID, id, endpoint, actor string) error {
	if endpoint == "" || !ValidEndpoint(endpoint) {
		return ErrInvalid
	}
	if repo, ok := s.repository.(DeviceEndpointRepository); ok {
		s.mu.Lock()
		defer s.mu.Unlock()
		n, ok := s.data.Nodes[id]
		if !ok || n.Revoked || n.Static || n.Network != networkID {
			return ErrInvalid
		}
		a := s.nextAudit(actor, "node.endpoint", id)
		if err := repo.CommitDeviceEndpoint(n, endpoint, a); err != nil {
			return err
		}
		n.Endpoint = endpoint
		s.data.Nodes[id] = n
		s.peerIndex = nil
		s.appendAudit(a)
		return nil
	}
	return s.change(func(d *Data) error {
		n, ok := d.Nodes[id]
		if !ok || n.Revoked || n.Static || n.Network != networkID {
			return ErrInvalid
		}
		n.Endpoint = endpoint
		d.Nodes[id] = n
		d.audit(actor, "node.endpoint", id)
		return nil
	})
}

// Virtual and tunnel interfaces are not sensible default recommendations for phones.
// Explicit manually entered gateway endpoints are still allowed.
func RecommendedLANInterface(name string) bool {
	for _, p := range []string{"docker", "br-", "virbr", "veth", "cni", "flannel", "cali", "kube", "mesh", "wg", "tun", "tap", "tailscale", "podman", "vnet", "dummy"} {
		if strings.HasPrefix(strings.ToLower(name), p) {
			return false
		}
	}
	return name != "lo" && name != "bun0"
}
