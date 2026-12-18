package localtls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tunnelbun/pkg/tunnelbunclient"
)

func TestOrigin(t *testing.T) {
	for _, tc := range []struct{ host, port, want string }{{"tunnelbun.local", "8443", "https://tunnelbun.local:8443"}, {"192.168.1.50", "443", "https://192.168.1.50"}, {"fd12::50", "8443", "https://[fd12::50]:8443"}, {"fd12::50", "443", "https://[fd12::50]"}, {"fe80::50", "8443", ""}, {"127.0.0.1", "8443", ""}, {"example.com", "8443", ""}, {"0.0.0.0", "8443", ""}, {"tunnelbun.local/path", "8443", ""}, {"tunnelbun.local", "0", ""}} {
		got, e := Origin(tc.host, tc.port)
		if got != tc.want || (e != nil) != (tc.want == "") {
			t.Fatalf("%s: %q %v", tc.host, got, e)
		}
	}
}
func TestAuthorityTrustAndPersistence(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	a, e := Open(dir, "https://tunnelbun.local:8443")
	if e != nil {
		t.Fatal(e)
	}
	b, e := Open(dir, "https://tunnelbun.local:8443")
	if e != nil || a.Fingerprint != b.Fingerprint {
		t.Fatal("root changed", e)
	}
	for _, f := range []string{"authority.json", "ca.crt"} {
		i, e := os.Stat(filepath.Join(dir, f))
		if e != nil || i.Mode().Perm() != 0600 {
			t.Fatalf("%s permissions: %v", f, e)
		}
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	srv.TLS = a.Config()
	srv.StartTLS()
	defer srv.Close()
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	check := func(ca []byte, host string, want bool) {
		t.Helper()
		c, e := tunnelbunclient.HTTPClient(ca)
		if e != nil {
			t.Fatal(e)
		}
		tr := c.Transport.(*http.Transport)
		tr.Proxy = nil
		tr.DialContext = dial
		defer tr.CloseIdleConnections()
		r, e := c.Get("https://" + host + ":8443")
		if r != nil {
			r.Body.Close()
		}
		if (e == nil) != want {
			t.Fatalf("host %s: %v", host, e)
		}
	}
	check(a.PEM, "tunnelbun.local", true)
	check(a.PEM, "wrong.local", false)
	check(nil, "tunnelbun.local", false)
	other, e := Open(filepath.Join(t.TempDir(), "tls"), "https://tunnelbun.local:8443")
	if e != nil {
		t.Fatal(e)
	}
	check(other.PEM, "tunnelbun.local", false)
	ip, e := Open(dir, "https://192.168.1.50:8443")
	if e != nil {
		t.Fatal(e)
	}
	leaf, e := ip.GetCertificate(nil)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(leaf.Certificate[0])
	if e != nil || cert.VerifyHostname("192.168.1.50") != nil {
		t.Fatal("IP SAN missing", e)
	}
	old, _ := a.GetCertificate(nil)
	a.renew = time.Now().Add(-time.Second)
	fresh, e := a.GetCertificate(&tls.ClientHelloInfo{})
	if e != nil || old == fresh {
		t.Fatal("leaf did not rotate", e)
	}
	if e = os.WriteFile(filepath.Join(dir, "authority.json"), []byte("broken"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = Open(dir, "https://tunnelbun.local:8443"); e == nil {
		t.Fatal("silently replaced damaged CA")
	}
}
