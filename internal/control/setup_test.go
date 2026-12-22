package control

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"tunnelbun/internal/core"
	"tunnelbun/internal/testfixture"
)

func TestGuidedSetup(t *testing.T) {
	d := t.TempDir()
	pw := filepath.Join(d, "pw")
	if e := os.WriteFile(pw, []byte("a-long-test-password"), 0600); e != nil {
		t.Fatal(e)
	}
	for _, a := range []string{"amd64", "arm64"} {
		if e := os.WriteFile(filepath.Join(d, "tunnelbunctl-linux-"+a+".tar.gz"), []byte("bundle-"+a), 0600); e != nil {
			t.Fatal(e)
		}
	}
	st, e := testfixture.OpenNetworks(filepath.Join(d, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	if e = st.CreateNetwork(core.Network{ID: "studio", Name: "Studio", Prefix: "172.22.1.0/24"}, "admin"); e != nil {
		t.Fatal(e)
	}
	h, e := newServer(context.Background(), st, Settings{BaseURL: "https://tunnelbun.local:8443", IdentityStore: testIdentity(t, filepath.Join(d, "identity.json"), pw), AgentDownloadDir: d, PrivateCA: []byte("test-public-ca"), CAFingerprint: "test-fingerprint"})
	if e != nil {
		t.Fatal(e)
	}
	var cookie *http.Cookie
	call := func(method, path string, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		if method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	csrf := func(w *httptest.ResponseRecorder) string {
		m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
		if len(m) != 2 {
			t.Fatal("missing csrf", w.Code)
		}
		return m[1]
	}
	if w := call("GET", "/networks/studio/setup", nil); w.Code != 303 {
		t.Fatal(w.Code)
	}
	if w := call("GET", "/downloads/ca.crt", nil); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := call("GET", "/downloads/tunnelbunctl-linux-arm64.tar.gz", nil); w.Code != 200 || w.Body.String() != "bundle-arm64" {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := call("GET", "/downloads/state.json", nil); w.Code != 404 {
		t.Fatal(w.Code)
	}
	w := call("GET", "/login", nil)
	cookie = w.Result().Cookies()[0]
	w = call("POST", "/login", url.Values{"username": {"admin"}, "password": {"a-long-test-password"}, "csrf": {csrf(w)}})
	for _, c := range w.Result().Cookies() {
		if c.Name == "tunnelbun_session" && c.Value != "" {
			cookie = c
		}
	}
	w = call("GET", "/connect?network=studio&platform=android", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Gateway not assigned") || !strings.Contains(w.Body.String(), "Fix gateway setup") {
		t.Fatal("missing onboarding remedy", w.Code, w.Body.String())
	}
	path := "/networks/studio/setup?endpoint=192.168.50.10:51900&name=studio-hub"
	w = call("GET", path, nil)
	body := html.UnescapeString(w.Body.String())
	for _, s := range []string{"172.22.1.0/24", "https://tunnelbun.local:8443", "-network 'studio'", "-endpoint '192.168.50.10:51900' -port 51900", "--cacert \"$work/tunnelbun-ca.crt\"", "test-fingerprint"} {
		if w.Code != 200 || !strings.Contains(body, s) {
			t.Fatal("missing", s, w.Code, body)
		}
	}
	if unexpectedScript(body) {
		t.Fatal("JS added")
	}
	if w = call("GET", path+"&download=install", nil); w.Code != 200 {
		t.Fatal(w.Code)
	} else {
		syntax(t, w.Body.String())
	}
	if w = call("GET", "/networks/studio/setup?endpoint=192.168.50.10:51900&name=bad%3Bname&download=install", nil); w.Code != 400 {
		t.Fatal("injected name accepted", w.Code)
	}
	invite, e := st.NewInvite("studio", "admin")
	if e != nil {
		t.Fatal(e)
	}
	b := make([]byte, 32)
	b[0] = 9
	j, e := st.Join(invite, core.JoinRequest{Name: "studio-hub", Endpoint: "192.168.50.10:51900", PublicKey: base64.StdEncoding.EncodeToString(b)})
	if e != nil {
		t.Fatal(e)
	}
	// Validation errors must name the problem and preserve the proposed values.
	for _, tc := range []struct{ v4, v6, discovery, want string }{
		{"192.168.50.10/24", "", "1", "IPv4 LAN must be a private network CIDR"},
		{"172.22.1.0/24", "", "1", "overlaps overlay studio"},
		{"", "fe80::/64", "1", "IPv6 LAN must be a network prefix"},
		{"", "", "1", "discovery requires advertised LAN"},
	} {
		page := call("GET", "/networks/studio/setup", nil)
		w = call("POST", "/gateway", url.Values{"csrf": {csrf(page)}, "network": {"studio"}, "node": {j.ID}, "subnet": {tc.v4}, "subnet6": {tc.v6}, "discovery": {tc.discovery}, "dns": {"1"}, "return": {"setup"}})
		body := html.UnescapeString(w.Body.String())
		if w.Code != 400 || !strings.Contains(body, `data-step="routing"`) || !strings.Contains(body, tc.want) || !strings.Contains(body, `name="subnet" value="`+tc.v4+`"`) || !strings.Contains(body, `name="subnet6" value="`+tc.v6+`"`) || !strings.Contains(body, `name="discovery" value="1" checked`) || !strings.Contains(body, `name="dns" value="1" checked`) {
			t.Fatal("missing validation or draft", w.Code, tc.want, body)
		}
		if st.Snapshot().Gateways["studio"].NodeID != "" {
			t.Fatal("invalid gateway committed")
		}
	}
	page := call("GET", "/networks/studio/setup", nil)
	w = call("POST", "/gateway", url.Values{"csrf": {csrf(page)}, "network": {"studio"}, "node": {j.ID}, "return": {"setup"}})
	if w.Code != 303 || st.Snapshot().Gateways["studio"].NodeID != j.ID {
		t.Fatal("overlay-only gateway failed", w.Code)
	}
	if page := call("GET", "/capabilities?network=studio&capability=dns&step=apply", nil); page.Code != 200 || strings.Contains(page.Body.String(), "DNS setup commands") || !strings.Contains(page.Body.String(), "Enable DNS protection") {
		t.Fatal("disabled DNS must not offer repair commands")
	}
	if e = st.SetGatewayDual("studio", j.ID, "192.168.50.0/24", "fd12:3456:789a:1::/64", "admin", true, true); e != nil {
		t.Fatal(e)
	}
	cfg, e := st.Config(j.ID, j.Token)
	if e != nil || cfg.GatewaySubnet != "192.168.50.0/24" || !cfg.GatewayDNS || cfg.Subnet != "" {
		t.Fatal(cfg, e)
	}
	w = call("GET", "/networks/studio/setup?lan=enp3s0&download=gateway", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "check-gateway -id '"+j.ID+"'") || !strings.Contains(w.Body.String(), "-lan-interface enp3s0") || !strings.Contains(w.Body.String(), "tunnelbun-dns-refresh.timer") || !strings.Contains(w.Body.String(), "avahi-utils") || !strings.Contains(w.Body.String(), "net.ipv6.conf.all.forwarding=1") {
		t.Fatal(w.Code, w.Body.String())
	}
	syntax(t, w.Body.String())
	w = call("GET", "/networks/studio/setup?download=gateway", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "lan=$(sudo tunnelbunctl lan-interface)") {
		t.Fatal("auto LAN unavailable", w.Code, w.Body.String())
	}
	syntax(t, w.Body.String())
	w = call("GET", "/networks/studio/setup?download=upgrade", nil)
	if w.Code != 200 || strings.Contains(w.Body.String(), "sudo tunnelbunctl join") {
		t.Fatal("upgrade would re-enrol", w.Code, w.Body.String())
	}
	syntax(t, w.Body.String())
	// A healthy WireGuard gateway with failed DNS probes needs actionable DNS-only
	// instructions in every entry point, not another full gateway installation.
	if e := st.ReportHealth(j.ID, j.Token, core.Health{Revision: cfg.GatewayRevision, Tunnel: true, Firewall: true, Forward4: true, Forward6: true, ListenPort: 51900}); e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{
		"/networks/studio/setup?step=verify",
		"/networks/studio/setup",
		"/capabilities?network=studio&capability=dns",
		"/dns?network=studio",
	} {
		page := call("GET", path, nil)
		body := html.UnescapeString(page.Body.String())
		for _, want := range []string{"DNS setup commands", "studio-hub", "check-gateway -id '" + j.ID + "'", "dnsmasq-base dnsutils", "tunnelbun-dns-refresh.timer", "tunnelbun-health.invalid A", "@" + cfg.IP, "@" + cfg.IP6, "Refresh readiness"} {
			if page.Code != 200 || !strings.Contains(body, want) {
				t.Fatalf("%s missing %q: %d", path, want, page.Code)
			}
		}
	}
	guide := makeDNSGuide(st.Snapshot(), core.Network{ID: "studio", Prefix: cfg.Prefix, Prefix6: cfg.Prefix6}, st.Health(j.ID))
	syntax(t, guide.Apply)
	if strings.Contains(guide.Apply, "restart tunnelbunctl") || strings.Contains(guide.Apply, "tunnelbunctl join") {
		t.Fatal("DNS-only repair must not restart or re-enrol the agent")
	}
	// The health endpoint rejects multiple reports inside one second.
	time.Sleep(1100 * time.Millisecond)
	hbody, _ := json.Marshal(core.Health{Revision: cfg.GatewayRevision, Tunnel: true, Firewall: true, Forward4: true, Forward6: true, DNS4: true, DNS6: true, ListenPort: 51900, LAN: []core.LANHint{{Interface: "eth0", Prefix: "192.168.50.0/24", Address: "192.168.50.10"}}})
	req := httptest.NewRequest("POST", "/api/v1/nodes/"+j.ID+"/health", strings.NewReader(string(hbody)))
	req.Header.Set("Authorization", "Bearer "+j.Token)
	hw := httptest.NewRecorder()
	h.ServeHTTP(hw, req)
	if hw.Code != 200 {
		t.Fatal(hw.Code, hw.Body.String())
	}
	if page := call("GET", "/networks/studio/setup?step=verify", nil); page.Code != 200 || !strings.Contains(page.Body.String(), "DNS resolver responding") || !strings.Contains(page.Body.String(), "<details><summary>Reapply resolver configuration</summary>") {
		t.Fatal("healthy DNS must show verified state with optional repair")
	}
	report, _ := json.Marshal(core.DNSReport{Queries: 8, Blocked: 3, Forwarded: 5, Rules: 1200, Logging: true})
	dreq := httptest.NewRequest("POST", "/api/v1/nodes/"+j.ID+"/dns-report", strings.NewReader(string(report)))
	dreq.Header.Set("Authorization", "Bearer "+j.Token)
	dw := httptest.NewRecorder()
	h.ServeHTTP(dw, dreq)
	if dw.Code != 200 {
		t.Fatal(dw.Code, dw.Body.String())
	}
	if page := call("GET", "/dns?network=studio", nil); page.Code != 200 || !strings.Contains(page.Body.String(), "1200") || !strings.Contains(page.Body.String(), "Local blocks") {
		t.Fatal(page.Code, page.Body.String())
	}

	w = call("GET", "/connect?network=studio&platform=android", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Gateway locally ready") {
		t.Fatal("ready gateway not reported", w.Code, w.Body.String())
	}
	w = call("GET", "/networks/studio/setup?candidate="+j.ID+"&suggest_lan=eth0", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "192.168.50.10:51900") {
		t.Fatal("LAN suggestions missing", w.Code)
	}
	if w = call("GET", "/networks/studio/setup?lan=bun0&download=gateway", nil); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if w = call("GET", "/downloads/ca.crt", nil); w.Code != 200 || w.Body.String() != "test-public-ca" {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = call("GET", "/connect?network=studio&platform=linux", nil); w.Code != 200 || !strings.Contains(html.UnescapeString(w.Body.String()), "-network 'studio'") || !strings.Contains(w.Body.String(), "Classic Chromecast") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = call("GET", "/connect?network=studio&platform=cast", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "No VPN installation required") || strings.Contains(w.Body.String(), "Download configuration") {
		t.Fatal("classic Chromecast offered a VPN import", w.Code, w.Body.String())
	}
	if w = call("GET", "/connect?network=studio&platform=tv", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "living-room-tv") || !strings.Contains(w.Body.String(), "Transfer the configuration privately") {
		t.Fatal("TV-specific setup missing", w.Code, w.Body.String())
	}

}
func syntax(t *testing.T, s string) {
	t.Helper()
	cmd := exec.Command("sh", "-n")
	cmd.Stdin = strings.NewReader(s)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatal(e, string(out), s)
	}
}

// Copy buttons are the only reviewed optional enhancement to server-rendered
// commands. Reject any other or inline script on these pages.
func unexpectedScript(body string) bool {
	return strings.Contains(strings.ReplaceAll(body, `<script src="/copy-command.js" defer></script>`, ""), "<script")
}
