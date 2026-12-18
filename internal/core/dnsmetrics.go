package core

import "time"

// DNSReport is a rolling observation, not a lifetime counter. It contains no client IPs.
type DNSQuery struct{ Domain, Type, Result string }
type DNSReport struct {
	Queries, Blocked, Forwarded, Cached, Other, Rules int
	Rows                                              []DNSQuery
	SourceUpdated, Observed                           time.Time
	Truncated, Logging                                bool
	Error                                             string
}

const DNSReportTTL = 5 * time.Minute

func (s *Store) ReportDNS(id, token string, r DNSReport) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.data.Nodes[id]
	g := s.data.Gateways[n.Network]
	if !ok || n.Revoked || n.Static || token == "" || n.TokenHash != Hash(token) || g.NodeID != id || !g.DNS {
		return ErrDenied
	}
	if r.Queries < 0 || r.Queries > 12000 || r.Blocked < 0 || r.Forwarded < 0 || r.Cached < 0 || r.Other < 0 || r.Blocked > r.Queries || r.Forwarded > r.Queries || r.Cached > r.Queries || r.Other > r.Queries || r.Blocked+r.Forwarded+r.Cached+r.Other != r.Queries || r.Rules < 0 || r.Rules > 500000 || len(r.Rows) > 50 || !cleanDiscoveryText(r.Error, 256) {
		return ErrInvalid
	}
	for _, q := range r.Rows {
		if !cleanDiscoveryText(q.Domain, 253) || !cleanDiscoveryText(q.Type, 24) || !(q.Result == "Blocked" || q.Result == "Forwarded" || q.Result == "Cached" || q.Result == "Other") {
			return ErrInvalid
		}
	}
	if s.dnsReports == nil {
		s.dnsReports = map[string]DNSReport{}
	}
	now := time.Now().UTC()
	for k, v := range s.dnsReports {
		if now.Sub(v.Observed) > DNSReportTTL {
			delete(s.dnsReports, k)
		}
	}
	if old, ok := s.dnsReports[id]; ok && now.Sub(old.Observed) < time.Second {
		return ErrInvalid
	}
	r.Observed = now
	r.Rows = append([]DNSQuery(nil), r.Rows...)
	s.dnsReports[id] = r
	return nil
}
func (s *Store) DNSReport(network string) DNSReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.data.Gateways[network]
	n, ok := s.data.Nodes[g.NodeID]
	r := s.dnsReports[g.NodeID]
	if !ok || n.Revoked || n.Network != network || !g.DNS || time.Since(r.Observed) > DNSReportTTL {
		delete(s.dnsReports, g.NodeID)
		return DNSReport{}
	}
	r.Rows = append([]DNSQuery(nil), r.Rows...)
	return r
}
