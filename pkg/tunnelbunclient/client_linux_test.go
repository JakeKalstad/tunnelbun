package tunnelbunclient

import (
	"crypto/tls"
	"io"
	"tunnelbun/internal/localtls"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalNameSystemResolverPreservesTLS(t *testing.T) {
	d := t.TempDir()
	// A deterministic stand-in for the host's mDNS/NSS service; no LAN required.
	if err := os.WriteFile(filepath.Join(d, "getent"), []byte("#!/bin/sh\nprintf '127.0.0.1 STREAM %s\\n' \"$2\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", d+":"+os.Getenv("PATH"))
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	origin := "https://tunnelbun.local:" + port
	a, err := localtls.Open(filepath.Join(d, "tls"), origin)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })}
	defer srv.Close()
	go srv.Serve(tls.NewListener(ln, a.Config()))
	cl, err := HTTPClient(a.PEM)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.CloseIdleConnections()
	res, err := cl.Get(origin)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil || string(b) != "ok" {
		t.Fatal(err, string(b))
	}
	if res, err = cl.Get("https://wrong.local:" + port); err == nil {
		res.Body.Close()
		t.Fatal("hostname mismatch accepted")
	}
}
