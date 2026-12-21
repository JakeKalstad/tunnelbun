package dnsfilter

import (
	"bytes"
	"strings"
	"testing"
	"tunnelbun/internal/core"
)

func TestApplicationDNS(t *testing.T) {
	var out bytes.Buffer
	r := core.ApplicationDNSRecord{Name: "postgres.tb-apps.apps.home.arpa", IP: "10.203.2.4"}
	if e := RenderApplicationDNS(&out, []core.ApplicationDNSRecord{r}, "10.203.2.0/24"); e != nil || !strings.Contains(out.String(), "host-record=postgres.tb-apps.apps.home.arpa,10.203.2.4,30") {
		t.Fatal(e, out.String())
	}
	for _, bad := range []core.ApplicationDNSRecord{{Name: r.Name, IP: "10.203.3.4"}, {Name: "evil.home.arpa\nserver=192.168.1.1", IP: r.IP}, {Name: r.Name, IP: "127.0.0.1"}} {
		if e := RenderApplicationDNS(&out, []core.ApplicationDNSRecord{bad}, "10.203.2.0/24"); e == nil {
			t.Fatal("accepted", bad)
		}
	}
	if e := RenderApplicationDNS(&out, []core.ApplicationDNSRecord{r, r}, "10.203.2.0/24"); e == nil {
		t.Fatal("duplicate")
	}
}
