package control

import (
	"context"
	"encoding/json"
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
	"tunnelbun/internal/rtcice"
	"tunnelbun/internal/testfixture"
)

func TestRTCAndClusterAccess(t *testing.T) {
	dir := t.TempDir()
	st, e := testfixture.OpenNetworks(filepath.Join(dir, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	pw := filepath.Join(dir, "pw")
	if e = os.WriteFile(pw, []byte("a-long-test-password"), 0600); e != nil {
		t.Fatal(e)
	}
	h, e := newServer(context.Background(), st, Settings{BaseURL: "https://tunnelbun.local:8443", TURN: &rtcice.Config{Address: "10.203.2.1", Secret: strings.Repeat("ab", 32)}, IdentityStore: testIdentity(t, filepath.Join(dir, "identity.json"), pw)})
	if e != nil {
		t.Fatal(e)
	}
	req := func(method, path, body, ct string, c *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", ct)
		if c != nil {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	form := func(path string, v url.Values, c *http.Cookie) *httptest.ResponseRecorder {
		return req("POST", path, v.Encode(), "application/x-www-form-urlencoded", c)
	}
	csrf := func(w *httptest.ResponseRecorder) string {
		m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
		if len(m) != 2 {
			t.Fatal("missing csrf", w.Code)
		}
		return m[1]
	}
	login := func(user, request string) (*http.Cookie, string, string) {
		w := req("GET", "/login?request="+url.QueryEscape(request), "", "", nil)
		w = form("/login", url.Values{"username": {user}, "password": {"a-long-test-password"}, "csrf": {csrf(w)}, "request": {request}}, w.Result().Cookies()[0])
		if w.Code != 303 {
			t.Fatal("login", w.Code, w.Body.String())
		}
		for _, c := range w.Result().Cookies() {
			if c.Name == "tunnelbun_session" && c.Value != "" {
				return c, csrf(req("GET", "/rtc", "", "", c)), w.Header().Get("Location")
			}
		}
		t.Fatal("no session")
		return nil, "", ""
	}
	admin, a, _ := login("admin", "")
	post := func(path string, v url.Values) {
		v.Set("csrf", a)
		w := form(path, v, admin)
		if w.Code != 303 {
			t.Fatal(path, w.Code, w.Body.String())
		}
	}
	post("/identity/group-create", url.Values{"name": {"tunnelbun-home"}})
	post("/identity/user-create", url.Values{"username": {"alice"}, "password": {"a-long-test-password"}})
	post("/identity/user-create", url.Values{"username": {"outsider"}, "password": {"a-long-test-password"}})
	post("/identity/user-update", url.Values{"username": {"alice"}, "groups": {"tunnelbun-home"}})
	w := form("/rtc", url.Values{"csrf": {a}, "network": {"home"}}, admin)
	if w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	room := w.Header().Get("Location")
	id := strings.TrimPrefix(room, "/rtc/")
	alice, b, redirect := login("alice", "tunnelbun-rtc:"+id)
	if redirect != room {
		t.Fatal(redirect)
	}
	outsider, c, _ := login("outsider", "")
	third, d, _ := login("admin", "")
	if w = req("GET", room, "", "", outsider); w.Code != 403 || !strings.Contains(w.Body.String(), "does not have access") {
		t.Fatal("outsider room", w.Code)
	}
	if w = req("GET", "/clusters", "", "", alice); w.Code != 403 {
		t.Fatal("clusters access", w.Code)
	}
	if w = req("GET", "/clusters", "", "", admin); w.Code != 200 || strings.Contains(w.Body.String(), "<script") {
		t.Fatal("clusters render", w.Code)
	}
	w = req("GET", room, "", "", alice)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "/rtc-client.js") || !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatal("RTC render", w.Code)
	}
	if w = req("GET", "/devices", "", "", admin); strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src") {
		t.Fatal("RTC CSP leaked")
	}
	sig := func(cookie *http.Cookie, csrf, action, sdp string, status int) rtcOutput {
		raw, _ := json.Marshal(rtcInput{csrf, action, sdp})
		w := req("POST", room+"/signal", string(raw), "application/json", cookie)
		if w.Code != status {
			t.Fatalf("%s: %d != %d %s", action, w.Code, status, w.Body.String())
		}
		var v rtcOutput
		if status == 200 {
			if e := json.Unmarshal(w.Body.Bytes(), &v); e != nil {
				t.Fatal(e)
			}
		}
		return v
	}
	sig(nil, a, "join", "", 401)
	sig(admin, "wrong", "join", "", 403)
	sig(outsider, c, "join", "", 403)
	caller := sig(admin, a, "join", "", 200)
	if caller.Role != "caller" || len(caller.ICEServers) != 2 || caller.ICEServers[1].Credential == "" {
		t.Fatal("role")
	}
	if retry := sig(admin, a, "join", "", 200); retry.ICEServers[1].Credential != caller.ICEServers[1].Credential {
		t.Fatal("credentials changed on retry")
	} // retry before negotiation
	sig(admin, a, "offer", "offer", 409)
	callee := sig(alice, b, "join", "", 200)
	if callee.Role != "callee" || len(callee.ICEServers) != 2 || callee.ICEServers[1].Credential == caller.ICEServers[1].Credential {
		t.Fatal("role")
	}
	sig(third, d, "join", "", 409)
	sig(alice, b, "offer", "wrong", 409)
	sig(admin, a, "offer", "offer", 200)
	sig(admin, a, "offer", "replay", 409)
	if sig(alice, b, "poll", "", 200).Offer != "offer" {
		t.Fatal("missing offer")
	}
	sig(alice, b, "answer", "answer", 200)
	if sig(admin, a, "poll", "", 200).Answer != "answer" {
		t.Fatal("missing answer")
	}
	sig(alice, b, "leave", "", 200)
	sig(admin, a, "poll", "", 404)
	if w = req("GET", room, "", "", alice); w.Code != 404 || !strings.Contains(w.Body.String(), "Room unavailable") {
		t.Fatal("missing room diagnostic", w.Code)
	}
}
func TestClusterValidationAndScript(t *testing.T) {
	v := clusterView{Name: "tunnelbun-dev", Servers: "1", Agents: "2", Port: "6443", Pods: "10.42.0.0/16", Services: "10.43.0.0/16", Docker: "172.31.240.0/24"}
	d := core.Data{Networks: []core.Network{{ID: "home", Prefix: "10.203.2.0/24"}}, Gateways: map[string]core.Gateway{"home": {Subnet: "192.168.0.0/24"}}}
	a, b, p, e := validateCluster(v, d)
	if e != nil {
		t.Fatal(e)
	}
	script := clusterScript(v, "10.203.2.1", "test-node", a, b, p)
	for _, want := range []string{"ip='10.203.2.1'", "--api-port \"127.0.0.1:$port\"", "--tls-san=$ip@server:*", "--kubeconfig-update-default=false", "umask 077", "docker','network','inspect", "--subnet \"$docker_subnet\"", "tunnelbunctl k3d-proxy -id $node -ip $ip -port $port"} {
		if !strings.Contains(script, want) {
			t.Fatal("missing", want)
		}
	}
	if _, e := exec.LookPath("bash"); e == nil {
		cmd := exec.Command("bash", "-n")
		// Check the inner Bash program as well as the outer heredoc wrapper.
		body := strings.SplitN(script, "bash -s <<'TUNNELBUN_K3D_SETUP'\n", 2)
		if len(body) != 2 {
			t.Fatal("missing isolated Bash wrapper")
		}
		cmd.Stdin = strings.NewReader(strings.TrimSuffix(body[1], "TUNNELBUN_K3D_SETUP\n"))
		if out, e := cmd.CombinedOutput(); e != nil {
			t.Fatal(e, string(out))
		}
	}
	for _, change := range []func(*clusterView){
		func(x *clusterView) { x.Name = "x; touch /tmp/x" },
		func(x *clusterView) { x.Pods = "10.203.2.0/24" },
		func(x *clusterView) { x.Services = "192.168.0.0/24" },
		func(x *clusterView) { x.Servers = "2" },
		func(x *clusterView) { x.Services = x.Pods },
		func(x *clusterView) { x.Docker = x.Pods },
		func(x *clusterView) { x.Docker = "10.203.2.0/24" },
	} {
		bad := v
		change(&bad)
		if _, _, _, e := validateCluster(bad, d); e == nil {
			t.Fatal("accepted invalid config", bad)
		}
	}
}
func TestRTCExpiry(t *testing.T) {
	now := time.Now()
	s := Server{rtc: rtcStore{rooms: map[string]*rtcRoom{"expired": {Created: now.Add(-rtcLifetime - time.Minute)}, "inactive": {Created: now, A: rtcMember{Seen: now.Add(-3 * time.Minute)}, B: rtcMember{Seen: now}}, "waiting": {Created: now, A: rtcMember{Seen: now.Add(-3 * time.Minute)}}, "waiting-expired": {Created: now, A: rtcMember{Seen: now.Add(-16 * time.Minute)}}, "fresh": {Created: now}}}}
	s.rtcPrune(now)
	if len(s.rtc.rooms) != 2 || s.rtc.rooms["fresh"] == nil || s.rtc.rooms["waiting"] == nil {
		t.Fatal(s.rtc.rooms)
	}
}
func TestByteSize(t *testing.T) {
	for n, want := range map[uint64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 21584: "21.1 KiB", 31792: "31.0 KiB"} {
		if got := byteSize(n); got != want {
			t.Fatal(n, got, want)
		}
	}
}

// A pasted setup block must fail without exiting the operator's shell or
// changing its options. A restricted PATH guarantees a safe preflight failure.
func TestClusterPasteFailureKeepsShellOpen(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash unavailable")
	}
	dir := t.TempDir()
	if err := os.Symlink(bash, filepath.Join(dir, "bash")); err != nil {
		t.Fatal(err)
	}
	v := clusterView{Name: "tunnelbun-dev", Pods: "10.42.0.0/16", Services: "10.43.0.0/16", Docker: "172.31.240.0/24"}
	script := clusterScript(v, "10.203.2.1", "test-node", 1, 2, 6443)
	for _, mode := range []string{"paste", "download"} {
		t.Run(mode, func(t *testing.T) {
			input := script
			if mode == "download" {
				file := filepath.Join(dir, "setup.sh")
				if err := os.WriteFile(file, []byte(script), 0600); err != nil {
					t.Fatal(err)
				}
				input = "bash " + sh(file) + "\n"
			}
			cmd := exec.Command(bash, "--noprofile", "--norc", "-c", "before=$-\n"+input+"rc=$?\n[[ $before == $- ]] || exit 90\nprintf 'PARENT_ALIVE:%s\\n' \"$rc\"\n")
			cmd.Env = []string{"PATH=" + dir, "HOME=" + dir, "LC_ALL=C"}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatal(err, string(out))
			}
			for _, want := range []string{"Missing dependency: docker", "Cluster setup failed during: Prerequisite checks (exit 1)", "PARENT_ALIVE:1"} {
				if !strings.Contains(string(out), want) {
					t.Fatalf("missing %q in %s", want, out)
				}
			}
		})
	}
}

// Exercise the actual generated Python preflight with Docker's nullable IPAM
// responses, while ensuring the check still rejects overlapping routes.
func TestClusterNetworkOverlapPreflight(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	v := clusterView{Name: "tunnelbun-dev", Pods: "10.42.0.0/16", Services: "10.43.0.0/16", Docker: "172.31.240.0/24"}
	script := clusterScript(v, "10.203.2.1", "test-node", 1, 2, 6443)
	_, body, ok := strings.Cut(script, "<<'PYTHON'\n")
	if !ok {
		t.Fatal("missing network overlap preflight")
	}
	body, _, ok = strings.Cut(body, "\nPYTHON\n")
	if !ok {
		t.Fatal("missing preflight terminator")
	}
	const harness = `import json, subprocess, sys
routes, networks = sys.argv[1:3]
source = sys.stdin.read()
def fake(args, **kwargs):
    if args[0] == 'ip': return routes.encode()
    if args[:3] == ['docker','network','ls']: return 'fixture\n'
    if args[:3] == ['docker','network','inspect']: return networks.encode()
    raise AssertionError(args)
subprocess.check_output = fake
sys.argv = ['preflight','10.42.0.0/16','10.43.0.0/16','172.31.240.0/24']
exec(compile(source, 'generated-preflight', 'exec'))
`
	for _, tc := range []struct{ name, routes, networks, conflict string }{
		{"nullable IPAM", `[{"dst":"default"},{"dst":"192.168.0.0/24"}]`, `[{"Name":"host","IPAM":{"Config":null}},{"Name":"none","IPAM":null},{"IPAM":{}},{},{"IPAM":{"Config":[null,{}, {"Subnet":"172.17.0.0/16"},{"Subnet":"fd00::/64"}]}}]`, ""},
		{"empty IPAM", `[]`, `[{"IPAM":{"Config":[]}}]`, ""},
		{"Docker overlap", `[]`, `[{"IPAM":{"Config":null}},{"IPAM":{"Config":[{"Subnet":"172.31.240.0/25"}]}}]`, "172.31.240.0/25"},
		{"pod overlap", `[{"dst":"10.42.1.0/24"}]`, `[]`, "10.42.1.0/24"},
		{"service overlap", `[]`, `[{"IPAM":{"Config":[{"Subnet":"10.43.0.0/16"}]}}]`, "10.43.0.0/16"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(python, "-c", harness, tc.routes, tc.networks)
			cmd.Stdin = strings.NewReader(body)
			out, err := cmd.CombinedOutput()
			if tc.conflict == "" {
				if err != nil {
					t.Fatalf("%v: %s", err, out)
				}
			} else if err == nil || !strings.Contains(string(out), "CIDR conflict with existing host/Docker route: "+tc.conflict) {
				t.Fatalf("expected conflict %s; got %v: %s", tc.conflict, err, out)
			}
		})
	}
}
