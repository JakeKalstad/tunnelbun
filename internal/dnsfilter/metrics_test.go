package dnsfilter

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDNSMetrics(t *testing.T) {
	var b strings.Builder
	for _, msg := range []string{"1 10.0.0.3/555 query[A] ads.example.com from 10.0.0.3", "1 10.0.0.3/555 config ads.example.com is NXDOMAIN", "2 10.0.0.3/555 query[AAAA] example.org from 10.0.0.3", "2 10.0.0.3/555 forwarded example.org to 9.9.9.9", "2 10.0.0.3/555 reply example.org is NXDOMAIN", "3 10.0.0.3/555 query[A] example.net from 10.0.0.3", "3 10.0.0.3/555 cached example.net is 192.0.2.1", "4 10.0.0.3/555 query[A] tunnelbun-health.invalid from 10.0.0.3", "4 10.0.0.3/555 config tunnelbun-health.invalid is 127.0.0.1", "dnsmasq: 5 10.0.0.3/555 query[HTTPS] pending.example.net from 10.0.0.3"} {
		raw, _ := json.Marshal(map[string]string{"MESSAGE": msg, "_PID": "1"})
		b.Write(raw)
		b.WriteByte('\n')
	}
	r, e := ParseJournal(strings.NewReader(b.String()), true)
	if e != nil || r.Queries != 4 || r.Blocked != 1 || r.Forwarded != 1 || r.Cached != 1 || r.Other != 1 || len(r.Rows) != 4 {
		t.Fatal(r, e)
	}
	r, e = ParseJournal(strings.NewReader(b.String()), false)
	if e != nil || len(r.Rows) != 0 || r.Blocked != 1 {
		t.Fatal(r, e)
	}
}
func TestManagedSourceAtomic(t *testing.T) {
	good := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !good {
			fmt.Fprintln(w, "not a valid blocklist")
			return
		}
		for i := 0; i < 1100; i++ {
			fmt.Fprintf(w, "0.0.0.0 ads%d.example.org\n", i)
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "hosts")
	if e := updateSource(context.Background(), server.Client(), server.URL, path); e != nil {
		t.Fatal(e)
	}
	first, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	good = false
	if e = updateSource(context.Background(), server.Client(), server.URL, path); e == nil {
		t.Fatal("invalid source accepted")
	}
	second, _ := os.ReadFile(path)
	if string(first) != string(second) {
		t.Fatal("last good source lost")
	}
	var b strings.Builder
	if e = RenderWithSource(&b, "10.203.2.1", "bun0", "9.9.9.9", "", "", path, nil, []string{"ads1.example.org"}, true); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(b.String(), "address=/ads0.example.org/") || strings.Contains(b.String(), "address=/ads1.example.org/") || !strings.Contains(b.String(), "log-queries=extra") || !strings.Contains(b.String(), "address=/tunnelbun-block-test.invalid/") {
		t.Fatal("render wrong")
	}
}
