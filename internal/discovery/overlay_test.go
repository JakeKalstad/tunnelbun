package discovery

import (
	"encoding/binary"
	"testing"
	"tunnelbun/internal/core"
)

func TestOverlayResponses(t *testing.T) {
	v := core.Service{Protocol: "mDNS", Type: "_googlecast._tcp", Name: "TV", Host: "tv.local", Port: 8009, Address: "192.168.50.21"}
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q[4:], 1)
	q = append(q, dnsName{"_googlecast", "_tcp", "local"}.wire()...)
	q = append16(q, rrPTR)
	q = append16(q, 1)
	if p := OverlayResponses(q, []core.Service{v}, "home", false, false); len(p) != 0 {
		t.Fatal("QM multicast incorrectly answered")
	}
	if p := OverlayResponses(q, []core.Service{v}, "home", true, false); len(p) != 1 {
		t.Fatal("direct query missing")
	}
	q[len(q)-2] = 0x80
	if p := OverlayResponses(q, []core.Service{v}, "home", false, false); len(p) != 1 {
		t.Fatal("QU query missing")
	}
	q[len(q)-2] = 0
	binary.BigEndian.PutUint16(q, 0x1234)
	p := OverlayResponses(q, []core.Service{v}, "home", false, true)
	if len(p) != 1 || len(p[0]) > 512 || binary.BigEndian.Uint16(p[0]) != 0x1234 || binary.BigEndian.Uint16(p[0][4:]) != 1 {
		t.Fatal("invalid legacy response")
	}
	_, off, ok := readName(p[0], 12)
	if !ok {
		t.Fatal("missing question")
	}
	_, off, ok = readName(p[0], off+4)
	if !ok || binary.BigEndian.Uint16(p[0][off+2:]) != 1 || binary.BigEndian.Uint32(p[0][off+4:]) != 10 {
		t.Fatal("legacy class/TTL")
	}
}
