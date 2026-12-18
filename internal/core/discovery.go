package core

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
	"unicode"
)

const DiscoveryTTL = 3 * time.Minute
const MaxServices = 256

// Service records are untrusted LAN advertisements. Addresses must lie within the
// selected gateway's advertised subnet. No links are fetched from the LAN.
type Service struct {
	Name, Type, Host, Address, Protocol, TXT string
	Port                                     uint16
}
type DiscoveryReport struct {
	Services []Service
	Observed time.Time
	Error    string
}

var serviceTypes = map[string]bool{"_googlecast._tcp": true, "_airplay._tcp": true, "_raop._tcp": true, "_ipp._tcp": true, "_ipps._tcp": true, "_printer._tcp": true, "_smb._tcp": true, "_ssh._tcp": true, "_http._tcp": true, "_https._tcp": true, "_spotify-connect._tcp": true, "_hap._tcp": true, "ssdp:mediarenderer": true, "ssdp:mediaserver": true, "ssdp:dial": true}

func DiscoveryType(t string) bool { return serviceTypes[t] }
func DiscoveryTypes() []string {
	var out []string
	for k := range serviceTypes {
		if strings.HasPrefix(k, "_") {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
func cleanDiscoveryText(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func ServiceAllowed(v Service, g Gateway) bool {
	if !DiscoveryType(v.Type) || v.Port == 0 || v.Name == "" || !cleanDiscoveryText(v.Name, 256) || !cleanDiscoveryText(v.Host, 256) {
		return false
	}
	if len(v.TXT) > 512 || (v.Protocol != "mDNS" && v.TXT != "") {
		return false
	}
	for _, t := range strings.Split(v.TXT, "\n") {
		if !cleanDiscoveryText(t, 255) {
			return false
		}
	}
	a, e := netip.ParseAddr(v.Address)
	if e != nil || a.Is4In6() || a.Zone() != "" || a.IsLinkLocalUnicast() || !a.IsGlobalUnicast() {
		return false
	}
	prefix := g.Subnet
	if a.Is6() {
		prefix = g.Subnet6
	}
	p, e := netip.ParsePrefix(prefix)
	if e != nil || !p.Contains(a) || (a.Is4() && (a == p.Addr() || !p.Contains(a.Next()))) {
		return false
	}
	return (v.Protocol == "mDNS" && strings.HasPrefix(v.Type, "_")) || (v.Protocol == "SSDP" && strings.HasPrefix(v.Type, "ssdp:"))
}
func (s *Store) ReportDiscovery(id, token string, report DiscoveryReport) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.data.Nodes[id]
	if !ok || n.Revoked || n.Static || token == "" || n.TokenHash != Hash(token) {
		return ErrDenied
	}
	g := s.data.Gateways[n.Network]
	if g.NodeID != id || !g.Discovery {
		return ErrDenied
	}
	if len(report.Services) > MaxServices || !cleanDiscoveryText(report.Error, 256) {
		return ErrInvalid
	}
	if s.discovery == nil {
		s.discovery = map[string]DiscoveryReport{}
	}
	now := time.Now()
	if old, ok := s.discovery[id]; ok && now.Sub(old.Observed) < 5*time.Second {
		return fmt.Errorf("%w: discovery reporting too frequently", ErrInvalid)
	}
	seen := map[Service]bool{}
	var services []Service
	for _, v := range report.Services {
		if !ServiceAllowed(v, g) {
			return ErrInvalid
		}
		if !seen[v] {
			seen[v] = true
			services = append(services, v)
		}
	}
	sort.Slice(services, func(i, j int) bool {
		a, b := services[i], services[j]
		return a.Type+a.Name+a.Address < b.Type+b.Name+b.Address
	})
	s.discovery[id] = DiscoveryReport{Services: services, Observed: now, Error: report.Error}
	return nil
}
func (s *Store) discoveryLocked(networkID string) DiscoveryReport {
	g := s.data.Gateways[networkID]
	if !g.Discovery {
		return DiscoveryReport{}
	}
	r := s.discovery[g.NodeID]
	if r.Observed.IsZero() || time.Since(r.Observed) > DiscoveryTTL {
		return DiscoveryReport{}
	}
	for _, v := range r.Services {
		if !ServiceAllowed(v, g) {
			return DiscoveryReport{}
		}
	}
	r.Services = append([]Service(nil), r.Services...)
	return r
}
func (s *Store) Discovery(networkID string) DiscoveryReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.discoveryLocked(networkID)
}
func (s *Store) NodeDiscovery(id, token string) (DiscoveryReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.data.Nodes[id]
	if !ok || n.Revoked || n.Static || token == "" || n.TokenHash != Hash(token) {
		return DiscoveryReport{}, ErrDenied
	}
	return s.discoveryLocked(n.Network), nil
}
