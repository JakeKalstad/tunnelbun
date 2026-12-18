package agent

import (
	"context"
	"tunnelbun/pkg/tunnelbunclient"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// A co-located private-CA controller can be reached independently of the
// resolver and tunnel. Probe the original HTTPS origin with normal TLS
// verification before using loopback. Never send credentials to the probe.
func controllerClient(s State) (*http.Client, bool, error) {
	cl, e := tunnelbunclient.HTTPClient(s.CA)
	if e != nil {
		return nil, false, e
	}
	u, e := url.Parse(s.Server)
	if e != nil || u.Scheme != "https" || len(s.CA) == 0 || !strings.HasSuffix(strings.ToLower(u.Hostname()), ".local") {
		return cl, false, nil
	}
	tr := cl.Transport.(*http.Transport).Clone()
	original := tr.DialContext
	tr.Proxy = nil
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		h, p, e := net.SplitHostPort(address)
		if e == nil && strings.EqualFold(h, u.Hostname()) {
			return original(ctx, network, net.JoinHostPort("127.0.0.1", p))
		}
		return original(ctx, network, address)
	}
	local := *cl
	local.Transport = tr
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(s.Server, "/")+"/healthz", nil)
	if e == nil {
		if resp, e := local.Do(req); e == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				cl.CloseIdleConnections()
				return &local, true, nil
			}
		}
	}
	tr.CloseIdleConnections()
	return cl, false, nil
}
func ControllerLocal(s State) bool {
	cl, local, e := controllerClient(s)
	if e == nil {
		cl.CloseIdleConnections()
	}
	return local
}
func controllerHTTP(s State) (*http.Client, error) { c, _, e := controllerClient(s); return c, e }
