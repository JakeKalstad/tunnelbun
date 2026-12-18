package control

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"tunnelbun/internal/core"
	"tunnelbun/internal/testfixture"
)

func TestRestrictedGatewayProtocolAndAutomationRetry(t *testing.T) {
	dir := t.TempDir()
	st, e := testfixture.OpenNetworks(filepath.Join(dir, "state"))
	if e != nil {
		t.Fatal(e)
	}
	pw := filepath.Join(dir, "pw")
	if e = os.WriteFile(pw, []byte("a-long-test-password"), 0600); e != nil {
		t.Fatal(e)
	}
	h, e := newServer(context.Background(), st, Settings{BaseURL: "https://tunnelbun.local:8443", IdentityStore: testIdentity(t, filepath.Join(dir, "identity"), pw)})
	if e != nil {
		t.Fatal(e)
	}
	key := func(i byte) string { b := make([]byte, 32); b[0] = i; return base64.StdEncoding.EncodeToString(b) }
	gw, e := st.EnrollAuthorized("home", "admin", core.JoinRequest{Name: "gateway", PublicKey: key(1), Endpoint: "192.168.1.2:51820"}, false)
	if e != nil {
		t.Fatal(e)
	}
	if e = st.SetGateway("home", gw.ID, "", "admin", false); e != nil {
		t.Fatal(e)
	}
	cfg, e := st.Config(gw.ID, gw.Token)
	if e != nil {
		t.Fatal(e)
	}
	if e = st.ReportHealth(gw.ID, gw.Token, core.Health{Revision: cfg.GatewayRevision, AccessPolicyVersion: 1, Tunnel: true, Firewall: true, Forward4: true, Forward6: true}); e != nil {
		t.Fatal(e)
	}
	if e = st.SetAccessPolicy("home", "admin", core.AccessPolicy{Restricted: true}); e != nil {
		t.Fatal(e)
	}
	call := func(method, path, token, body, capability string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://tunnelbun.local:8443"+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		if capability != "" {
			r.Header.Set("X-Tunnelbun-Access-Policy", capability)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	path := "/api/v1/nodes/" + gw.ID + "/config"
	if w := call("GET", path, gw.Token, "", ""); w.Code != 403 {
		t.Fatal("legacy gateway accepted", w.Code)
	}
	w := call("GET", path, gw.Token, "", "1")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"AccessRestricted":true`) {
		t.Fatal(w.Code, w.Body.String())
	}
	// Directly use a second fresh network for the API retry test so this test need not sleep for health rate limiting.
	other, e := st.EnrollAuthorized("p2p", "admin", core.JoinRequest{Name: "gateway2", PublicKey: key(2), Endpoint: "192.168.1.3:51820"}, false)
	if e != nil {
		t.Fatal(e)
	}
	if e = st.SetGateway("p2p", other.ID, "", "admin", false); e != nil {
		t.Fatal(e)
	}
	cfg, e = st.Config(other.ID, other.Token)
	if e != nil {
		t.Fatal(e)
	}
	if e = st.ReportHealth(other.ID, other.Token, core.Health{Revision: cfg.GatewayRevision, AccessPolicyVersion: 1, Tunnel: true, Firewall: true, Forward4: true, Forward6: true}); e != nil {
		t.Fatal(e)
	}
	token, e := st.CreateAutomationKey("admin", "agent", "p2p", "devices", 1, 1)
	if e != nil {
		t.Fatal(e)
	}
	payload := `{"name":"test-agent","public_key":"` + key(3) + `"}`
	result := map[string]any{}
	for i := 0; i < 2; i++ {
		w = call("POST", "/api/v1/automation/enroll_device", token, payload, "")
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var got map[string]any
		if e = json.Unmarshal(w.Body.Bytes(), &got); e != nil {
			t.Fatal(e)
		}
		if i == 0 {
			result = got
		} else if got["id"] != result["id"] {
			t.Fatal("duplicate device")
		}
	}
	if len(st.Snapshot().Nodes) != 3 {
		t.Fatal("duplicate enrollment created")
	}
	if w = call("POST", "/api/v1/automation/access_policy", token, `{}`, ""); w.Code != 200 || strings.Contains(w.Body.String(), gw.ID) {
		t.Fatal(w.Code, w.Body.String())
	}
}
