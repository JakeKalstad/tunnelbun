// Package dnsfilter produces a restricted dnsmasq configuration; dnsmasq handles DNS transport and caching.
package dnsfilter

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"tunnelbun/internal/core"
)

var ifaceRE = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,14}$`)
var labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func domain(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	if _, e := netip.ParseAddr(s); e == nil {
		return false
	}
	for _, p := range strings.Split(s, ".") {
		if !labelRE.MatchString(p) {
			return false
		}
	}
	return true
}

var defaults = []string{"doubleclick.net", "googlesyndication.com", "googleadservices.com", "adnxs.com", "adsrvr.org", "scorecardresearch.com", "adform.net", "amazon-adsystem.com", "criteo.com", "criteo.net", "taboola.com", "outbrain.com", "pubmatic.com", "openx.net", "rubiconproject.com", "casalemedia.com", "bidswitch.net", "demdex.net", "mathtag.com", "serving-sys.com", "quantserve.com", "yieldmo.com", "smartadserver.com"}

func load(path string) (map[string]bool, error) {
	out := map[string]bool{}
	if path == "" {
		return out, nil
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() > 32<<20 {
		return nil, fmt.Errorf("invalid list file")
	}
	s := bufio.NewScanner(io.LimitReader(f, 32<<20))
	for s.Scan() {
		line, _, _ := strings.Cut(s.Text(), "#")
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		if a, e := netip.ParseAddr(parts[0]); e == nil {
			if !a.IsUnspecified() && !a.IsLoopback() {
				continue
			}
			parts = parts[1:]
		}
		for _, v := range parts {
			v = strings.ToLower(strings.TrimSuffix(v, "."))
			if domain(v) {
				out[v] = true
				if len(out) > 250000 {
					return nil, fmt.Errorf("too many domains")
				}
			}
		}
	}
	return out, s.Err()
}
func match(a, b string) bool { return a == b || strings.HasSuffix(a, "."+b) }
func ParseDomains(text string) ([]string, error) {
	seen := map[string]bool{}
	for _, v := range strings.Fields(text) {
		v = strings.ToLower(strings.TrimSuffix(v, "."))
		if !domain(v) {
			return nil, fmt.Errorf("invalid domain: %q", v)
		}
		seen[v] = true
	}
	if len(seen) > 500 {
		return nil, fmt.Errorf("too many dashboard rules")
	}
	var out []string
	for v := range seen {
		out = append(out, v)
	}
	sort.Strings(out)
	return out, nil
}
func Render(w io.Writer, ip, iface, upstream, list, allow string, rules, exceptions []string) error {
	return RenderWithSource(w, ip, iface, upstream, list, allow, "", rules, exceptions, false)
}

func RenderWithSource(w io.Writer, ip, iface, upstream, list, allow, source string, rules, exceptions []string, logging bool) error {
	ips := strings.Split(ip, ",")
	a, e := netip.ParseAddr(ips[0])
	if e != nil || !core.PrivateIPv4(a) || !ifaceRE.MatchString(iface) || len(ips) > 2 {
		return fmt.Errorf("invalid gateway binding")
	}
	if len(ips) == 2 {
		v, e := netip.ParseAddr(ips[1])
		if e != nil || !v.Is6() || v.As16()[0] != 0xfd || v.Zone() != "" {
			return fmt.Errorf("invalid IPv6 gateway binding")
		}
	}
	u, e := netip.ParseAddr(upstream)
	if e != nil || u.IsUnspecified() || u.IsLoopback() || u.IsMulticast() || u == a || (len(ips) == 2 && u.String() == ips[1]) || u.Zone() != "" {
		return fmt.Errorf("invalid upstream")
	}
	blocked, e := load(list)
	if e != nil {
		return e
	}
	managed, e := load(source)
	if e != nil {
		return e
	}
	for v := range managed {
		blocked[v] = true
	}
	allowed, e := load(allow)
	if e != nil {
		return e
	}
	for _, v := range rules {
		if !domain(v) {
			return fmt.Errorf("invalid dashboard block domain")
		}
		blocked[v] = true
	}
	for _, v := range exceptions {
		if !domain(v) {
			return fmt.Errorf("invalid dashboard allow domain")
		}
		allowed[v] = true
	}
	if len(allowed) > 1000 {
		return fmt.Errorf("too many allowlist domains")
	}
	for _, v := range defaults {
		blocked[v] = true
	}
	// Preserve conservative exception semantics: skip ancestors and descendants of an allow entry.
	protected := map[string]bool{}
	for v := range allowed {
		for x := v; x != ""; {
			protected[x] = true
			_, rest, ok := strings.Cut(x, ".")
			if !ok {
				break
			}
			x = rest
		}
	}
	var domains []string
	for v := range blocked {
		if protected[v] {
			continue
		}
		skip := false
		for x := v; x != ""; {
			if allowed[x] {
				skip = true
				break
			}
			_, rest, ok := strings.Cut(x, ".")
			if !ok {
				break
			}
			x = rest
		}
		if !skip {
			domains = append(domains, v)
		}
	}
	sort.Strings(domains)
	var b strings.Builder
	fmt.Fprintf(&b, "# Tunnelbun DNS filter. Bind only to the overlay address.\nlisten-address=%s\nbind-dynamic\nno-resolv\nno-hosts\nserver=%s\ncache-size=10000\ndomain-needed\nlocal=/local/\nlocal=/home.arpa/\nhost-record=tunnelbun-health.invalid,127.0.0.1,::1\naddress=/tunnelbun-block-test.invalid/\n", ip, u.String())
	if logging {
		b.WriteString("log-queries=extra\nlog-facility=-\n")
	}
	for _, v := range domains {
		fmt.Fprintf(&b, "address=/%s/\n", v)
	}
	_, e = io.WriteString(w, b.String())
	return e
}

// RenderLocalHost adds a validated controller record, not a wildcard .local forwarder.
func RenderLocalHost(w io.Writer, host, addresses string) error {
	host = strings.ToLower(host)
	if !domain(host) || !strings.HasSuffix(host, ".local") {
		return fmt.Errorf("invalid local controller hostname")
	}
	for _, raw := range strings.Split(addresses, ",") {
		a, e := netip.ParseAddr(raw)
		if e != nil || !a.IsGlobalUnicast() || a.Zone() != "" || a.Is4In6() {
			return fmt.Errorf("invalid controller address")
		}
	}
	_, e := fmt.Fprintf(w, "host-record=%s,%s\n", host, addresses)
	return e
}
