package discovery

import (
	"encoding/binary"
	"tunnelbun/internal/core"
	"net/netip"
	"strings"
	"unicode/utf8"
)

// A deliberately small, bounded DNS-SD responder. It re-advertises resolved
// service records rather than tunnelling arbitrary multicast frames. The
// synthetic host and instance names avoid claiming the original host's name.
const mdnsTTL = 15
const maxMDNSPacket = 1232
const (
	rrA    = 1
	rrPTR  = 12
	rrTXT  = 16
	rrAAAA = 28
	rrSRV  = 33
	rrANY  = 255
)

type dnsName []string

func (n dnsName) equal(other dnsName) bool {
	if len(n) != len(other) {
		return false
	}
	for i := range n {
		if !strings.EqualFold(n[i], other[i]) {
			return false
		}
	}
	return true
}
func (n dnsName) wire() []byte {
	var out []byte
	for _, label := range n {
		if len(label) == 0 || len(label) > 63 {
			return nil
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	if len(out) > 255 {
		return nil
	}
	return out
}
func readName(p []byte, off int) (dnsName, int, bool) {
	var n dnsName
	end := -1
	total := 1
	for steps := 0; steps < 128; steps++ {
		if off >= len(p) || off < 0 {
			return nil, 0, false
		}
		l := int(p[off])
		if l&0xc0 == 0xc0 {
			if off+1 >= len(p) {
				return nil, 0, false
			}
			ptr := (l&63)<<8 | int(p[off+1])
			if ptr >= off {
				return nil, 0, false
			}
			if end < 0 {
				end = off + 2
			}
			off = ptr
			continue
		}
		off++
		if l == 0 {
			if end < 0 {
				end = off
			}
			return n, end, true
		}
		if l > 63 || off+l > len(p) || total+l+1 > 255 {
			return nil, 0, false
		}
		n = append(n, string(p[off:off+l]))
		off += l
		total += l + 1
	}
	return nil, 0, false
}

type question struct {
	name    dnsName
	kind    uint16
	unicast bool
}

func questions(p []byte) []question {
	if len(p) < 12 || len(p) > 9000 || binary.BigEndian.Uint16(p[2:4])&0xf800 != 0 {
		return nil
	}
	count := int(binary.BigEndian.Uint16(p[4:6]))
	if count < 1 || count > 16 {
		return nil
	}
	off := 12
	out := make([]question, 0, count)
	for i := 0; i < count; i++ {
		n, next, ok := readName(p, off)
		if !ok || next+4 > len(p) {
			return nil
		}
		kind, cls := binary.BigEndian.Uint16(p[next:]), binary.BigEndian.Uint16(p[next+2:])
		off = next + 4
		if cls&0x7fff != 1 {
			continue
		}
		out = append(out, question{n, kind, cls&0x8000 != 0})
	}
	return out
}

type resource struct {
	name dnsName
	kind uint16
	data []byte
}

func append16(b []byte, n uint16) []byte { return binary.BigEndian.AppendUint16(b, n) }
func (r resource) wire() []byte {
	b := r.name.wire()
	if b == nil || len(r.data) > 1024 {
		return nil
	}
	b = append16(b, r.kind)
	cls := uint16(1)
	if r.kind != rrPTR {
		cls |= 0x8000
	}
	b = append16(b, cls)
	b = binary.BigEndian.AppendUint32(b, mdnsTTL)
	b = append16(b, uint16(len(r.data)))
	return append(b, r.data...)
}
func instanceLabel(v core.Service, network string) string {
	suffix := "-mg-" + core.Hash(network + "\x00" + v.Name + "\x00" + v.Type + "\x00" + v.Host)[:8]
	name := v.Name
	for len(name)+len(suffix) > 63 {
		_, n := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-n]
	}
	return name + suffix
}
func records(v core.Service, network string) (dnsName, dnsName, dnsName, []resource) {
	if v.Protocol != "mDNS" || !core.DiscoveryType(v.Type) {
		return nil, nil, nil, nil
	}
	parts := strings.Split(v.Type, ".")
	if len(parts) != 2 {
		return nil, nil, nil, nil
	}
	typ := dnsName{parts[0], parts[1], "local"}
	instance := append(dnsName{instanceLabel(v, network)}, typ...)
	host := dnsName{"mg-" + core.Hash(network + "\x00" + v.Host + "\x00" + v.Name + "\x00" + v.Type)[:16], "local"}
	a, e := netip.ParseAddr(v.Address)
	if e != nil || a.IsLinkLocalUnicast() || !a.IsGlobalUnicast() {
		return nil, nil, nil, nil
	}
	srv := append16(make([]byte, 4), v.Port)
	srv = append(srv, host.wire()...)
	txt := []byte{0}
	if v.TXT != "" {
		txt = nil
		for _, t := range strings.Split(v.TXT, "\n") {
			if len(t) > 255 {
				continue
			}
			txt = append(txt, byte(len(t)))
			txt = append(txt, t...)
		}
		if len(txt) == 0 {
			txt = []byte{0}
		}
	}
	k := uint16(rrA)
	if a.Is6() {
		k = rrAAAA
	}
	return typ, instance, host, []resource{{typ, rrPTR, instance.wire()}, {instance, rrSRV, srv}, {instance, rrTXT, txt}, {host, k, a.AsSlice()}}
}

// Responses contain complete PTR/SRV/TXT/address sets, split by service to
// avoid IP fragmentation. A query cannot introduce records into the response.
func ResponsePackets(query []byte, services []core.Service, network string) ([][]byte, bool) {
	qs := questions(query)
	if len(qs) == 0 {
		return nil, false
	}
	var packets [][]byte
	unicast := true
	for _, q := range qs {
		if !q.unicast {
			unicast = false
		}
	}
	seen := map[string]bool{}
	for _, v := range services {
		typ, instance, host, rs := records(v, network)
		if rs == nil {
			continue
		}
		match := false
		for _, q := range qs {
			if (q.name.equal(typ) && (q.kind == rrPTR || q.kind == rrANY)) || (q.name.equal(instance) && (q.kind == rrSRV || q.kind == rrTXT || q.kind == rrANY)) || (q.name.equal(host) && (q.kind == rrA || q.kind == rrAAAA || q.kind == rrANY)) {
				match = true
				break
			}
		}
		if !match {
			continue
		}
		key := strings.Join(instance, "\x00") + "\x00" + v.Address
		if seen[key] {
			continue
		}
		seen[key] = true
		b := make([]byte, 12)
		binary.BigEndian.PutUint16(b[2:], 0x8400)
		count := 0
		for _, r := range rs {
			wire := r.wire()
			if len(wire) == 0 || len(b)+len(wire) > maxMDNSPacket {
				break
			}
			b = append(b, wire...)
			count++
		}
		if count != len(rs) {
			continue
		}
		binary.BigEndian.PutUint16(b[6:], uint16(count))
		packets = append(packets, b)
		if len(packets) >= 32 {
			break
		}
	}
	return packets, unicast
}
