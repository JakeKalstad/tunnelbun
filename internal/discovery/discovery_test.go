package discovery

import (
	"encoding/binary"
	"tunnelbun/internal/core"
	"net/netip"
	"strings"
	"testing"
)

func testGateway() core.Gateway {
	return core.Gateway{Subnet: "192.168.50.0/24", Subnet6: "fd12:3456:789a:1::/64", Discovery: true}
}
func TestAvahiAndSSDP(t *testing.T) {
	raw := `=;eth0;IPv4;Living\032Room;_googlecast._tcp;local;cast.local;192.168.50.21;8009;"id=abc" "fn=Living Room"
=;eth0;IPv6;Living\032Room;_googlecast._tcp;local;cast.local;fd12:3456:789a:1::21;8009;"id=abc"
=;eth1;IPv4;Other;_googlecast._tcp;local;other.local;192.168.50.22;8009;
=;eth0;IPv4;Outside;_googlecast._tcp;local;x.local;192.168.99.21;8009;
=;eth0;IPv6;Link;_googlecast._tcp;local;x.local;fe80::21;8009;
=;eth0;IPv4;Unknown;_unknown._tcp;local;x.local;192.168.50.22;80;
`
	v := ParseAvahi(strings.NewReader(raw), "eth0", testGateway())
	if len(v) != 2 || v[0].Name != "Living Room" || v[0].TXT != "id=abc\nfn=Living Room" {
		t.Fatal(v)
	}
	ssdp := "HTTP/1.1 200 OK\r\nST: urn:dial-multiscreen-org:service:dial:1\r\nLOCATION: http://192.168.50.21:8008/ssdp/device-desc.xml\r\nUSN: uuid:test\r\n\r\n"
	s, ok := ParseSSDP(ssdp, netip.MustParseAddr("192.168.50.21"), testGateway())
	if !ok || s.Port != 8008 || s.Type != "ssdp:dial" {
		t.Fatal(s, ok)
	}
	if _, ok = ParseSSDP(ssdp, netip.MustParseAddr("192.168.50.22"), testGateway()); ok {
		t.Fatal("spoofed location accepted")
	}
}
func TestMDNSResponse(t *testing.T) {
	v := core.Service{Name: "Living Room", Host: "cast.local", Address: "192.168.50.21", Type: "_googlecast._tcp", Protocol: "mDNS", Port: 8009, TXT: "id=abc\nfn=Living Room"}
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q[4:], 1)
	q = append(q, dnsName{"_googlecast", "_tcp", "local"}.wire()...)
	q = append16(q, rrPTR)
	q = append16(q, 1)
	p, qu := ResponsePackets(q, []core.Service{v}, "home")
	if qu || len(p) != 1 || binary.BigEndian.Uint16(p[0][6:]) != 4 || len(p[0]) > maxMDNSPacket {
		t.Fatal(p, qu)
	}
	off := 12
	types := map[uint16]bool{}
	for i := 0; i < 4; i++ {
		_, next, ok := readName(p[0], off)
		if !ok || next+10 > len(p[0]) {
			t.Fatal("bad name")
		}
		kind := binary.BigEndian.Uint16(p[0][next:])
		types[kind] = true
		n := int(binary.BigEndian.Uint16(p[0][next+8:]))
		off = next + 10 + n
	}
	if off != len(p[0]) || !types[rrPTR] || !types[rrA] || !types[rrSRV] || !types[rrTXT] {
		t.Fatal(types)
	}
	q[len(q)-2] = 0x80
	_, qu = ResponsePackets(q, []core.Service{v}, "home")
	if !qu {
		t.Fatal("QU ignored")
	}
	v.Address = "fd12:3456:789a:1::21"
	p, _ = ResponsePackets(q, []core.Service{v}, "home")
	if len(p) != 1 {
		t.Fatal("IPv6 missing")
	}
	bad := make([]byte, 18)
	binary.BigEndian.PutUint16(bad[4:], 1)
	bad[12] = 0xc0
	bad[13] = 12
	if p, _ := ResponsePackets(bad, []core.Service{v}, "home"); len(p) != 0 {
		t.Fatal("cyclic pointer accepted")
	}
}
