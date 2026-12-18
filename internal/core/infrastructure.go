package core

import (
	"net/netip"
	"regexp"
	"time"
)

const InfrastructureTTL = 3 * time.Minute

var clusterReportName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

type ClusterStatus struct {
	Name                        string
	Nodes, Ready, Pods, Running int
	APIHealthy                  bool
	PodsKnown                   bool
	MetricsKnown                bool
	CPUMilli, MemoryMiB         int64
}
type Infrastructure struct {
	Docker, K3d, Kubectl, Error string
	DockerReady                 bool
	Prefixes                    []string
	Clusters                    []ClusterStatus
	Observed                    time.Time
}

func (s *Store) ReportInfrastructure(id, token string, h Infrastructure) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.data.Nodes[id]
	if !ok || n.Revoked || n.Static || token == "" || n.TokenHash != Hash(token) {
		return ErrDenied
	}
	if len(h.Clusters) > 32 || len(h.Prefixes) > 256 || !cleanDiscoveryText(h.Error, 256) || !cleanDiscoveryText(h.Docker, 96) || !cleanDiscoveryText(h.K3d, 96) || !cleanDiscoveryText(h.Kubectl, 96) {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, c := range h.Clusters {
		if !clusterReportName.MatchString(c.Name) || seen[c.Name] || c.Nodes < 0 || c.Ready < 0 || c.Ready > c.Nodes || c.Pods < 0 || c.Running < 0 || c.Running > c.Pods || c.Nodes > 10000 || c.Pods > 1000000 || c.CPUMilli < 0 || c.CPUMilli > 1000000000 || c.MemoryMiB < 0 || c.MemoryMiB > 1000000000 {
			return ErrInvalid
		}
		seen[c.Name] = true
	}
	for _, raw := range h.Prefixes {
		p, e := netip.ParsePrefix(raw)
		if e != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() == 0 {
			return ErrInvalid
		}
	}
	if s.infrastructure == nil {
		s.infrastructure = map[string]Infrastructure{}
	}
	now := time.Now().UTC()
	for k, v := range s.infrastructure {
		if now.Sub(v.Observed) > InfrastructureTTL {
			delete(s.infrastructure, k)
		}
	}
	if prev, ok := s.infrastructure[id]; ok && now.Sub(prev.Observed) < time.Second {
		return ErrInvalid
	}
	h.Observed = now
	h.Prefixes = append([]string(nil), h.Prefixes...)
	h.Clusters = append([]ClusterStatus(nil), h.Clusters...)
	s.infrastructure[id] = h
	return nil
}
func (s *Store) Infrastructure(id string) Infrastructure {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.data.Nodes[id]
	if !ok || n.Revoked || n.Static {
		return Infrastructure{}
	}
	h := s.infrastructure[id]
	if time.Since(h.Observed) > InfrastructureTTL {
		return Infrastructure{}
	}
	h.Clusters = append([]ClusterStatus(nil), h.Clusters...)
	h.Prefixes = append([]string(nil), h.Prefixes...)
	return h
}
