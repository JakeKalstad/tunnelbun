// Package discovery inventories explicitly routed LAN services, not arbitrary traffic.
package discovery

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"tunnelbun/internal/core"
	"net"
	"net/netip"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Avahi's parsable output escapes service-instance characters as \DDD.
func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, e := strconv.ParseUint(s[i+1:i+4], 10, 8); e == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// Preserve printable DNS-SD TXT attributes, not arbitrary binary or multiline data.
var quotedTXT = regexp.MustCompile(`"([^"\r\n]*)"`)

func parseTXT(raw string) string {
	var out []string
	size := 0
	for _, m := range quotedTXT.FindAllStringSubmatch(raw, 32) {
		v := m[1]
		if len(v) > 255 || strings.IndexFunc(v, unicode.IsControl) >= 0 || size+len(v)+1 > 512 {
			continue
		}
		out = append(out, v)
		size += len(v) + 1
	}
	return strings.Join(out, "\n")
}
func ParseAvahi(r io.Reader, iface string, g core.Gateway) []core.Service {
	sc := bufio.NewScanner(r)
	var out []core.Service
	seen := map[core.Service]bool{}
	for sc.Scan() && len(out) < core.MaxServices {
		f := strings.SplitN(sc.Text(), ";", 10)
		if len(f) < 9 || f[0] != "=" || f[1] != iface || f[5] != "local" {
			continue
		}
		port, e := strconv.ParseUint(f[8], 10, 16)
		if e != nil {
			continue
		}
		v := core.Service{Name: unescape(f[3]), Type: f[4], Host: unescape(f[6]), Address: f[7], Port: uint16(port), Protocol: "mDNS"}
		if len(f) == 10 {
			v.TXT = parseTXT(f[9])
		}
		if a, e := netip.ParseAddr(v.Address); e == nil {
			v.Address = a.String()
		}
		if core.ServiceAllowed(v, g) && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

type limitedBuffer struct{ buffer bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.buffer.Len()+len(p) > 1<<20 {
		return 0, fmt.Errorf("discovery output limit")
	}
	return b.buffer.Write(p)
}
func Scan(ctx context.Context, iface string, g core.Gateway) (core.DiscoveryReport, error) {
	i, e := net.InterfaceByName(iface)
	if e != nil || i.Flags&net.FlagUp == 0 || i.Flags&net.FlagMulticast == 0 || i.Flags&net.FlagLoopback != 0 {
		return core.DiscoveryReport{}, fmt.Errorf("LAN interface unavailable or lacks multicast")
	}
	// Avahi handles mDNS caching, IPv4/IPv6 group membership, DNS compression and DNS-SD resolution.
	// Only results from the explicitly configured interface and advertised address range are exposed.
	c, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, "avahi-browse", "-a", "-r", "-t", "-p", "-k")
	var b limitedBuffer
	cmd.Stdout = &b
	err := cmd.Run()
	out := core.DiscoveryReport{Services: ParseAvahi(&b.buffer, iface, g)}
	if err != nil {
		out.Error = "mDNS scan failed; verify avahi-daemon and avahi-utils"
	}
	// SSDP uses active multicast M-SEARCH and unicast replies; never fetch Location URLs.
	for _, v := range scanSSDP(ctx, i, g) {
		if len(out.Services) >= core.MaxServices {
			break
		}
		out.Services = append(out.Services, v)
	}
	return out, nil
}
func ParseSSDP(raw string, source netip.Addr, g core.Gateway) (core.Service, bool) {
	if len(raw) > 8192 {
		return core.Service{}, false
	}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "HTTP/1.1 200 ") {
		return core.Service{}, false
	}
	h := map[string]string{}
	for _, line := range lines[1:] {
		k, v, ok := strings.Cut(line, ":")
		if ok {
			h[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	st := strings.ToLower(h["st"])
	kind := ""
	switch {
	case strings.HasPrefix(st, "urn:schemas-upnp-org:device:mediarenderer:"):
		kind = "ssdp:mediarenderer"
	case strings.HasPrefix(st, "urn:schemas-upnp-org:device:mediaserver:"):
		kind = "ssdp:mediaserver"
	case strings.HasPrefix(st, "urn:dial-multiscreen-org:service:dial:"):
		kind = "ssdp:dial"
	default:
		return core.Service{}, false
	}
	u, e := url.Parse(h["location"])
	if e != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return core.Service{}, false
	}
	a, e := netip.ParseAddr(u.Hostname())
	if e != nil || a != source.WithZone("") {
		return core.Service{}, false
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	n, e := strconv.ParseUint(port, 10, 16)
	if e != nil {
		return core.Service{}, false
	}
	name := h["usn"]
	if name == "" {
		name = kind
	}
	v := core.Service{Name: name, Type: kind, Address: a.String(), Port: uint16(n), Protocol: "SSDP"}
	return v, core.ServiceAllowed(v, g)
}
func scanSSDP(ctx context.Context, i *net.Interface, g core.Gateway) []core.Service {
	addrs, _ := i.Addrs()
	var out []core.Service
	seen := map[core.Service]bool{}
	used := map[bool]bool{}
	for _, raw := range addrs {
		p, e := netip.ParsePrefix(raw.String())
		if e != nil {
			continue
		}
		a := p.Addr()
		if used[a.Is6()] || !a.IsGlobalUnicast() {
			continue
		}
		sub := g.Subnet
		if a.Is6() {
			sub = g.Subnet6
		}
		q, e := netip.ParsePrefix(sub)
		if e != nil || !q.Contains(a) {
			continue
		}
		used[a.Is6()] = true
		for _, v := range scanSSDPSocket(ctx, i, a, g) {
			if !seen[v] && len(out) < core.MaxServices {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}
