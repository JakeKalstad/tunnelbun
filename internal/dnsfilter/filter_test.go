package dnsfilter

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRender(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	if e := os.WriteFile(path, []byte("0.0.0.0 ads.example.com # test\n127.0.0.1 localhost\n127.0.0.1 keep.example.com\n"), 0600); e != nil {
		t.Fatal(e)
	}
	var b bytes.Buffer
	if e := Render(&b, "10.203.2.1", "bun0", "9.9.9.9", path, "", []string{"tracker.example.com"}, []string{"keep.example.com", "sub.doubleclick.net"}); e != nil {
		t.Fatal(e)
	}
	v := b.String()
	for _, x := range []string{"listen-address=10.203.2.1", "address=/ads.example.com/", "address=/tracker.example.com/", "server=9.9.9.9"} {
		if !strings.Contains(v, x) {
			t.Fatal(x, v)
		}
	}
	for _, x := range []string{"address=/keep.example.com/", "address=/doubleclick.net/", "listen-address=0.0.0.0"} {
		if strings.Contains(v, x) {
			t.Fatal(x, v)
		}
	}
	if Render(&b, "0.0.0.0", "bun0", "9.9.9.9", "", "", nil, nil) == nil {
		t.Fatal("unsafe listen address")
	}
	if _, e := ParseDomains("ads.example.com\nserver=1.1.1.1"); e == nil {
		t.Fatal("injection accepted")
	}
}

func TestCustomPrivateGateway(t *testing.T) {
	var b bytes.Buffer
	if e := Render(&b, "172.20.1.1", "bun0", "9.9.9.9", "", "", nil, nil); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(b.String(), "listen-address=172.20.1.1") {
		t.Fatal(b.String())
	}
	if e := Render(&b, "8.8.8.8", "bun0", "9.9.9.9", "", "", nil, nil); e == nil {
		t.Fatal("public gateway accepted")
	}
}

func TestDualStackDNS(t *testing.T) {
	var b bytes.Buffer
	if e := Render(&b, "10.203.2.1,fd12::1", "bun0", "2620:fe::fe", "", "", nil, nil); e != nil || !strings.Contains(b.String(), "listen-address=10.203.2.1,fd12::1") {
		t.Fatal(b.String(), e)
	}
	if e := Render(&b, "10.203.2.1,fd12::1", "bun0", "fd12::1", "", "", nil, nil); e == nil {
		t.Fatal("resolver loop accepted")
	}
}

func TestControllerRecord(t *testing.T) {
	var b strings.Builder
	if e := RenderLocalHost(&b, "tunnelbun.local", "10.203.2.1,fd12::1"); e != nil || !strings.Contains(b.String(), "host-record=tunnelbun.local,10.203.2.1,fd12::1") {
		t.Fatal(e, b.String())
	}
	if e := RenderLocalHost(&b, "bad.local\nserver=8.8.8.8", "10.203.2.1"); e == nil {
		t.Fatal("injection accepted")
	}
}
