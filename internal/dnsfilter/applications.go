package dnsfilter

import (
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"tunnelbun/internal/core"
)

var appDNSName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}\.[a-z][a-z0-9-]{0,31}\.apps\.home\.arpa$`)

// RenderApplicationDNS only accepts private addresses within the DNS gateway's
// own network. A stale DNS record never gives permission to connect.
func RenderApplicationDNS(w io.Writer, records []core.ApplicationDNSRecord, overlay string) error {
	if len(records) == 0 {
		return nil
	}
	prefix, err := netip.ParsePrefix(overlay)
	if err != nil || !prefix.Addr().Is4() {
		return fmt.Errorf("invalid application DNS overlay")
	}
	seen := map[string]bool{}
	for _, r := range records {
		a, e := netip.ParseAddr(r.IP)
		if !appDNSName.MatchString(r.Name) || e != nil || !a.Is4() || !a.IsPrivate() || !prefix.Contains(a) || seen[r.Name] {
			return fmt.Errorf("invalid or duplicate application DNS record")
		}
		seen[r.Name] = true
		if _, e = fmt.Fprintf(w, "# tunnelbun-discovered-host\nhost-record=%s,%s,30\n", r.Name, r.IP); e != nil {
			return e
		}
	}
	return nil
}
