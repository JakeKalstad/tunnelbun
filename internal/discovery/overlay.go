package discovery

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"tunnelbun/internal/core"
)

// OverlayResponses accepts direct/legacy queries, or QU questions from
// multicast. Ordinary QM multicast requires fanout that WireGuard cannot
// provide; those packets are deliberately ignored.
func OverlayResponses(query []byte, services []core.Service, network string, direct bool, legacy bool) [][]byte {
	if len(query) < 12 || len(query) > 1232 {
		return nil
	}
	qs := questions(query)
	if len(qs) == 0 {
		return nil
	}
	packets, qu := ResponsePackets(query, services, network)
	packets = append(packets, overlayHostPackets(qs, services)...)
	if len(packets) > 32 {
		packets = packets[:32]
	}
	if !direct && !legacy && !qu {
		return nil
	}
	if !legacy {
		return packets
	}
	// RFC 6762 legacy response contains original question and ID, with
	// cache-flush disabled. The response is limited to traditional DNS size.
	if len(qs) != 1 || binary.BigEndian.Uint16(query[4:6]) != 1 {
		return nil
	}
	question := append16(qs[0].name.wire(), qs[0].kind)
	question = append16(question, 1)
	b := make([]byte, 12)
	copy(b[:2], query[:2])
	binary.BigEndian.PutUint16(b[2:], 0x8400)
	binary.BigEndian.PutUint16(b[4:], 1)
	b = append(b, question...)
	count := 0
	for _, p := range packets {
		off := 12
		for off < len(p) {
			_, next, ok := readName(p, off)
			if !ok || next+10 > len(p) {
				return nil
			}
			n := int(binary.BigEndian.Uint16(p[next+8:]))
			end := next + 10 + n
			if end > len(p) {
				return nil
			}
			if len(b)+end-off > 512 {
				binary.BigEndian.PutUint16(b[2:], 0x8600)
				binary.BigEndian.PutUint16(b[6:], uint16(count))
				return [][]byte{b}
			}
			offset := len(b)
			b = append(b, p[off:end]...)
			binary.BigEndian.PutUint16(b[offset+next-off+2:], 1)
			binary.BigEndian.PutUint32(b[offset+next-off+4:], 10)
			count++
			off = end
		}
	}
	if count == 0 {
		return nil
	}
	binary.BigEndian.PutUint16(b[6:], uint16(count))
	return [][]byte{b}
}

// The overlay can answer original single-label host names, but only for
// non-conflicting LAN observations. Service broadcasts still use synthetic
// names to avoid claiming advertisements on the gateway's own LAN.
func overlayHostPackets(qs []question, services []core.Service) [][]byte {
	type addresses struct{ v4, v6 map[netip.Addr]bool }
	hosts := map[string]*addresses{}
	types := map[string]bool{}
	for _, v := range services {
		if v.Protocol != "mDNS" || !core.DiscoveryType(v.Type) {
			continue
		}
		types[v.Type] = true
		h, ok := strings.CutSuffix(strings.ToLower(strings.TrimSuffix(v.Host, ".")), ".local")
		if !ok || len(h) == 0 || len(h) > 63 || h[0] == '-' || h[len(h)-1] == '-' {
			continue
		}
		valid := true
		for _, c := range h {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		a, e := netip.ParseAddr(v.Address)
		if e != nil || !a.IsGlobalUnicast() || a.IsLinkLocalUnicast() || a.Is4In6() || a.Zone() != "" {
			continue
		}
		set := hosts[h]
		if set == nil {
			set = &addresses{map[netip.Addr]bool{}, map[netip.Addr]bool{}}
			hosts[h] = set
		}
		if a.Is4() {
			set.v4[a] = true
		} else {
			set.v6[a] = true
		}
	}
	var out [][]byte
	packet := func(rr resource) {
		w := rr.wire()
		if w == nil || len(w)+12 > maxMDNSPacket {
			return
		}
		b := make([]byte, 12)
		binary.BigEndian.PutUint16(b[2:], 0x8400)
		binary.BigEndian.PutUint16(b[6:], 1)
		out = append(out, append(b, w...))
	}
	for _, q := range qs {
		if q.name.equal(dnsName{"_services", "_dns-sd", "_udp", "local"}) && (q.kind == rrPTR || q.kind == rrANY) {
			for typ := range types {
				p := strings.Split(typ, ".")
				if len(p) == 2 {
					packet(resource{q.name, rrPTR, dnsName{p[0], p[1], "local"}.wire()})
				}
			}
		}
		if len(q.name) != 2 || !strings.EqualFold(q.name[1], "local") {
			continue
		}
		set := hosts[strings.ToLower(q.name[0])]
		if set == nil || len(set.v4) > 1 || len(set.v6) > 1 {
			continue
		}
		if q.kind == rrA || q.kind == rrANY {
			for a := range set.v4 {
				packet(resource{q.name, rrA, a.AsSlice()})
			}
		}
		if q.kind == rrAAAA || q.kind == rrANY {
			for a := range set.v6 {
				packet(resource{q.name, rrAAAA, a.AsSlice()})
			}
		}
	}
	if len(out) > 16 {
		out = out[:16]
	}
	return out
}
