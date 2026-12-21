package dnsfilter

import (
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"time"

	"tunnelbun/internal/core"
)

// DiscoveryHosts promotes validated DNS-SD host records to ordinary DNS.
// Only single-label .local names are accepted; conflicting addresses in
// one address family are omitted rather than silently choosing a host.
type DiscoveryHost struct {
	Name, Alias string
	Addresses   []string
}

func DiscoveryHosts(report core.DiscoveryReport, gateway core.Gateway, reserved string, now time.Time) []DiscoveryHost {
	if !gateway.Discovery || report.Observed.IsZero() || now.Sub(report.Observed) > core.DiscoveryTTL || report.Observed.After(now.Add(time.Minute)) {
		return nil
	}
	reserved = strings.ToLower(strings.TrimSuffix(reserved, "."))
	type addressSet struct{ v4, v6 map[string]bool }
	hosts := map[string]*addressSet{}
	for _, svc := range report.Services {
		if svc.Protocol != "mDNS" || !core.ServiceAllowed(svc, gateway) {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(svc.Host, "."))
		label, ok := strings.CutSuffix(host, ".local")
		if !ok || !labelRE.MatchString(label) || host == reserved {
			continue
		}
		a, err := netip.ParseAddr(svc.Address)
		if err != nil {
			continue
		}
		set := hosts[host]
		if set == nil {
			set = &addressSet{map[string]bool{}, map[string]bool{}}
			hosts[host] = set
		}
		if a.Is4() {
			set.v4[a.String()] = true
		} else {
			set.v6[a.String()] = true
		}
	}
	var out []DiscoveryHost
	for host, set := range hosts {
		if len(set.v4) > 1 || len(set.v6) > 1 {
			continue
		}
		h := DiscoveryHost{Name: host, Alias: strings.TrimSuffix(host, ".local") + ".home.arpa"}
		for a := range set.v4 {
			h.Addresses = append(h.Addresses, a)
		}
		for a := range set.v6 {
			h.Addresses = append(h.Addresses, a)
		}
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func RenderDiscoveryHosts(w io.Writer, hosts []DiscoveryHost) error {
	for _, h := range hosts {
		if _, err := fmt.Fprintf(w, "# tunnelbun-discovered-host\nhost-record=%s,%s,%s,30\n", h.Name, h.Alias, strings.Join(h.Addresses, ",")); err != nil {
			return err
		}
	}
	return nil
}
