package dnsfilter

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"tunnelbun/internal/core"
)

func TestDNSServiceRendering(t *testing.T) {
	now := time.Now()
	g := core.Gateway{Discovery: true, Subnet: "192.168.50.0/24"}
	v := core.Service{Protocol: "mDNS", Type: "_googlecast._tcp", Host: "tv.local", Name: "Living room,invalid directive", Address: "192.168.50.2", Port: 8009, TXT: "fn=Living, room\nid=123"}
	r := core.DiscoveryReport{Observed: now, Services: []core.Service{v, v}}
	out := DiscoveryDNSService(r, g, "", now)
	if len(out) != 1 || out[0].Target != "tv.home.arpa" {
		t.Fatalf("%+v", out)
	}
	var b bytes.Buffer
	if err := RenderDNSService(&b, out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ptr-record=_services._dns-sd._udp.home.arpa,_googlecast._tcp.home.arpa", "ptr-record=_googlecast._tcp.home.arpa,tb-", "srv-host=tb-", ".home.arpa,tv.home.arpa,8009,0,0", "dns-rr=tb-"} {
		if !strings.Contains(b.String(), want) {
			t.Fatal(want, b.String())
		}
	}
	if strings.Contains(b.String(), "Living") {
		t.Fatal("unescaped data")
	}
	if len(DiscoveryDNSService(r, g, "", now.Add(4*time.Minute))) != 0 {
		t.Fatal("stale record")
	}
	v.Address = "192.168.50.3"
	r.Services = append(r.Services, v)
	if len(DiscoveryDNSService(r, g, "", now)) != 0 {
		t.Fatal("conflict published")
	}
}

// Exercise a printer-like TXT payload which cannot fit into a single
// hexadecimal dnsmasq config line, but fits losslessly in quoted TXT syntax.
func longPrinterTXT() string {
	return "pdl=" + strings.Repeat("application/example,", 12) + "end\nURF=" + strings.Repeat("CP1,RS300,SRGB24,", 14) + "W8\ntxtvers=1"
}

func TestDNSServiceLongTXT(t *testing.T) {
	now := time.Now()
	g := core.Gateway{Discovery: true, Subnet: "192.168.50.0/24"}
	v := core.Service{Protocol: "mDNS", Type: "_ipp._tcp", Host: "printer.local", Name: "Printer", Address: "192.168.50.2", Port: 631, TXT: longPrinterTXT()}
	r := core.DiscoveryReport{Observed: now, Services: []core.Service{v}}
	services := DiscoveryDNSService(r, g, "", now)
	if len(services) != 1 {
		t.Fatal("printer fixture rejected")
	}
	if len("dns-rr="+services[0].Instance+",16,")+2*len(services[0].TXT) <= 1024 {
		t.Fatal("fixture must reproduce an oversized hexadecimal line")
	}
	var b bytes.Buffer
	if e := RenderDNSService(&b, services); e != nil {
		t.Fatal(e)
	}
	got := b.String()
	want := "txt-record=" + services[0].Instance
	for _, s := range strings.Split(v.TXT, "\n") {
		want += ",\"" + s + "\""
	}
	if !strings.Contains(got, want+"\n") || strings.Contains(got, "dns-rr=") {
		t.Fatal("long TXT must fit into one compact record")
	}
	for _, line := range strings.Split(got, "\n") {
		if len(line) > maxDiscoveryConfigLine {
			t.Fatal("oversized config line")
		}
	}
	// A long ambiguous string is never injected, truncated, or published as
	// a misleading partial service. Host A/AAAA records are separate.
	v.TXT = strings.Replace(v.TXT, "end", "end\"#", 1)
	r.Services = []core.Service{v}
	b.Reset()
	if e := RenderDNSService(&b, DiscoveryDNSService(r, g, "", now)); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(b.String(), "ptr-record=") || !strings.Contains(b.String(), "omitted oversized") {
		t.Fatal("unsafe long TXT should be omitted")
	}
	if len(DiscoveryHosts(r, g, "", now)) != 1 {
		t.Fatal("host resolution must remain available")
	}
}

func TestDNSMasqGeneratedConfig(t *testing.T) {
	bin, err := exec.LookPath("dnsmasq")
	if err != nil {
		t.Skip("dnsmasq not installed; run make test-dns on a DNS gateway or CI with dnsmasq-base")
	}
	now := time.Now()
	g := core.Gateway{Discovery: true, Subnet: "192.168.50.0/24"}
	r := core.DiscoveryReport{Observed: now, Services: []core.Service{
		{Protocol: "mDNS", Type: "_ipp._tcp", Host: "printer.local", Name: "Printer", Address: "192.168.50.2", Port: 631, TXT: longPrinterTXT()},
		{Protocol: "mDNS", Type: "_googlecast._tcp", Host: "tv.local", Name: "TV", Address: "192.168.50.3", Port: 8009, TXT: "fn=Living, room\nid=123"},
	}}
	var b bytes.Buffer
	if err := RenderWithSource(&b, "10.203.2.1,fd12::1", "bun0", "9.9.9.9", "", "", "", nil, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := RenderDiscoveryHosts(&b, DiscoveryHosts(r, g, "", now)); err != nil {
		t.Fatal(err)
	}
	if err := RenderDNSService(&b, DiscoveryDNSService(r, g, "", now)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "dnsmasq.conf")
	if err := os.WriteFile(path, b.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "--test", "--conf-file="+path).CombinedOutput(); err != nil {
		t.Fatalf("dnsmasq rejected generated config: %v: %s", err, out)
	}
}
