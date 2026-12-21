package dnsfilter

import (
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"tunnelbun/internal/core"
)

// DNSService is a wide-area DNS-SD advertisement backed by a verified LAN
// mDNS observation. Synthetic instance labels avoid dnsmasq config injection.
type DNSService struct {
	Type, Instance, Target string
	Port                   uint16
	TXT                    []byte
}

func DiscoveryDNSService(report core.DiscoveryReport, gateway core.Gateway, reserved string, now time.Time) []DNSService {
	hosts := DiscoveryHosts(report, gateway, reserved, now)
	aliases := map[string]string{}
	for _, h := range hosts {
		aliases[h.Name] = h.Alias
	}
	seen := map[string]DNSService{}
	for _, svc := range report.Services {
		host := strings.ToLower(strings.TrimSuffix(svc.Host, "."))
		alias := aliases[host]
		if alias == "" || svc.Protocol != "mDNS" || !core.ServiceAllowed(svc, gateway) {
			continue
		}
		typ := svc.Type + ".home.arpa"
		id := "tb-" + core.Hash(svc.Name + "\x00" + svc.Type + "\x00" + host + "\x00" + fmt.Sprint(svc.Port))[:16] + "." + typ
		if _, ok := seen[id]; ok {
			continue
		}
		var txt []byte
		if svc.TXT != "" {
			for _, v := range strings.Split(svc.TXT, "\n") {
				txt = append(txt, byte(len(v)))
				txt = append(txt, []byte(v)...)
			}
		}
		if len(txt) == 0 {
			txt = []byte{0}
		}
		seen[id] = DNSService{typ, id, alias, svc.Port, txt}
	}
	out := make([]DNSService, 0, len(seen))
	for _, svc := range seen {
		out = append(out, svc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Instance < out[j].Instance })
	return out
}

// Older dnsmasq config readers split lines at a fixed buffer boundary.
// Hexadecimal doubles the length of TXT RDATA; keep a conservative margin
// below 1024 bytes, including directive and owner name.
const maxDiscoveryConfigLine = 900

// discoveryTXTDirective preserves raw bytes when possible. For a large
// printable record, use dnsmasq's compact comma-separated quoted TXT syntax.
// Never split a single DNS-SD TXT RR into multiple records or truncate a
// character-string. Unrepresentable long records are omitted as a whole.
func discoveryTXTDirective(svc DNSService) (string, bool) {
	raw := fmt.Sprintf("dns-rr=%s,16,%s", svc.Instance, hex.EncodeToString(svc.TXT))
	if len(raw) <= maxDiscoveryConfigLine {
		return raw, true
	}
	var b strings.Builder
	b.WriteString("txt-record=" + svc.Instance)
	for rest := svc.TXT; len(rest) > 0; {
		n := int(rest[0])
		rest = rest[1:]
		if n == 0 || n > len(rest) {
			return "", false
		}
		value := rest[:n]
		rest = rest[n:]
		for _, c := range value {
			// Avoid all parser escape and comment ambiguities. Short records
			// with these bytes continue to use the lossless hex syntax.
			if c < 32 || c > 126 || c == '"' || c == '\\' || c == '#' {
				return "", false
			}
		}
		b.WriteString(",\"")
		b.Write(value)
		b.WriteByte('"')
	}
	if b.Len() > maxDiscoveryConfigLine {
		return "", false
	}
	return b.String(), true
}

func RenderDNSService(w io.Writer, services []DNSService) error {
	types := map[string]bool{}
	for _, svc := range services {
		txt, ok := discoveryTXTDirective(svc)
		if !ok {
			// A hostname remains usable via the separately rendered A/AAAA
			// records. Do not advertise a broken or incomplete DNS-SD service.
			if _, err := fmt.Fprintln(w, "# Tunnelbun: omitted oversized DNS-SD instance (TXT cannot be encoded safely)"); err != nil {
				return err
			}
			continue
		}
		if !types[svc.Type] {
			if _, err := fmt.Fprintf(w, "# tunnelbun-discovered-host\nptr-record=_services._dns-sd._udp.home.arpa,%s\n", svc.Type); err != nil {
				return err
			}
			types[svc.Type] = true
		}
		if _, err := fmt.Fprintf(w, "# tunnelbun-discovered-host\nptr-record=%s,%s\n# tunnelbun-discovered-host\nsrv-host=%s,%s,%d,0,0\n# tunnelbun-discovered-host\n%s\n",
			svc.Type, svc.Instance, svc.Instance, svc.Target, svc.Port, txt); err != nil {
			return err
		}
	}
	return nil
}
