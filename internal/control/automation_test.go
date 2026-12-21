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

func TestAutomationScopesAndMCP(t *testing.T) {
	dir := t.TempDir()
	st, e := testfixture.OpenNetworks(filepath.Join(dir, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	pw := filepath.Join(dir, "pw")
	if e = os.WriteFile(pw, []byte("a-long-test-password"), 0600); e != nil {
		t.Fatal(e)
	}
	ids := testIdentity(t, filepath.Join(dir, "identity.json"), pw)
	h, e := newServer(context.Background(), st, Settings{BaseURL: "https://tunnelbun.local:8443", IdentityStore: ids})
	if e != nil {
		t.Fatal(e)
	}
	key, e := st.CreateAutomationKey("admin", "test", "home", "read", 1, 1)
	if e != nil {
		t.Fatal(e)
	}
	req := func(path, token, origin, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://tunnelbun.local:8443"+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	service, e := st.CreateServiceKey("admin", "agent-reader", "home", 1)
	if e != nil {
		t.Fatal(e)
	}
	if w := req("/api/v1/automation/network_status", service, "", "{}"); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := req("/api/v1/automation/revoke_device", service, "", `{"id":"x","confirm":"x"}`); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := req("/api/v1/automation/set_dns_policy", service, "", `{"block":"example.org","allow":"","confirm":"home"}`); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if len(st.ServiceKeys()) != 1 {
		t.Fatal("service identity missing")
	}
	if e := st.RevokeAutomationKey("admin", st.ServiceKeys()[0].ID); e == nil {
		t.Fatal("personal revocation accepted service identity")
	}
	if e := st.RevokeServiceKey("admin", st.ServiceKeys()[0].ID); e != nil {
		t.Fatal(e)
	}
	if w := req("/api/v1/automation/network_status", service, "", "{}"); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := req("/api/v1/automation/network_status", "", "", "{}"); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := req("/api/v1/automation/network_status", key, "https://evil.invalid", "{}"); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := req("/api/v1/automation/network_status", key, "", "{}"); w.Code != 200 || !strings.Contains(w.Body.String(), `"home"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := req("/api/v1/automation/revoke_device", key, "", `{"id":"x","confirm":"x"}`); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := req("/mcp", key, "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`); w.Code != 200 || !strings.Contains(w.Body.String(), "2025-11-25") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := req("/mcp", key, "", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`); w.Code != 200 || strings.Contains(w.Body.String(), "revoke_device") || !strings.Contains(w.Body.String(), "network_status") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := req("/mcp", key, "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`); w.Code != 202 {
		t.Fatal(w.Code)
	}
	if w := req("/mcp", key, "", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"network_status","arguments":{}}}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"isError":false`) {
		t.Fatal(w.Code, w.Body.String())
	}
	for i, net := range []string{"home", "p2p"} {
		inv, e := st.NewInvite(net, "admin")
		if e != nil {
			t.Fatal(e)
		}
		raw := make([]byte, 32)
		raw[0] = byte(i + 1)
		_, e = st.JoinStatic(inv, core.JoinRequest{Name: "device-" + net, PublicKey: base64.StdEncoding.EncodeToString(raw)})
		if e != nil {
			t.Fatal(e)
		}
	}
	w := req("/api/v1/automation/list_devices", key, "", "{}")
	if w.Code != 200 || strings.Contains(w.Body.String(), "device-p2p") || !strings.Contains(w.Body.String(), "device-home") || strings.Contains(w.Body.String(), "TokenHash") {
		t.Fatal(w.Code, w.Body.String())
	}
	var nodes []map[string]any
	if e = json.Unmarshal(w.Body.Bytes(), &nodes); e != nil || len(nodes) != 1 {
		t.Fatal(e, nodes)
	}
	if e = ids.AddGroup("admin", "tunnelbun-home", ""); e != nil {
		t.Fatal(e)
	}
	if e = ids.AddUser("admin", "alice", "", "", "a-long-test-password"); e != nil {
		t.Fatal(e)
	}
	if e = ids.EditUser("admin", "alice", "", "", "", []string{"tunnelbun-home"}, false); e != nil {
		t.Fatal(e)
	}
	alice, _ := ids.User("alice")
	own, e := st.EnrollAuthorized("home", "alice", core.JoinRequest{Name: "alice-private-device", PublicKey: base64.StdEncoding.EncodeToString([]byte(strings.Repeat("z", 32)))}, false)
	if e != nil {
		t.Fatal(e)
	}
	userKey, e := st.CreateAutomationKey("alice", "private-reader", "home", "read", 1, alice.Version)
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct{ path, body string }{
		{"/api/v1/automation/list_devices", "{}"},
		{"/mcp", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"list_devices","arguments":{}}}`},
	} {
		w := req(tc.path, userKey, "", tc.body)
		if w.Code != 200 || !strings.Contains(w.Body.String(), own.ID) || strings.Contains(w.Body.String(), "device-home") || strings.Contains(w.Body.String(), nodes[0]["id"].(string)) {
			t.Fatal("non-admin automation inventory leaked", w.Code, w.Body.String())
		}
	}
	if w := req("/api/v1/automation/access_policy", userKey, "", "{}"); w.Code != 403 {
		t.Fatal("non-admin policy inventory", w.Code)
	}
	op, e := st.CreateAutomationKey("admin", "operator", "home", "network", 1, 1)
	if e != nil {
		t.Fatal(e)
	}
	if w := req("/api/v1/automation/set_dns_policy", op, "", `{"block":"example.org","allow":"","confirm":"home"}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if len(st.Snapshot().DNSPolicies["home"].Block) != 1 {
		t.Fatal("policy not stored")
	}
	id := nodes[0]["id"].(string)
	if w := req("/api/v1/automation/revoke_device", op, "", `{"id":"`+id+`","confirm":"`+id+`"}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := req("/api/v1/automation/unknown-sensitive-name", op, "", "{}"); w.Code != 400 {
		t.Fatal(w.Code)
	}
	actions := map[string]bool{}
	for _, a := range st.Snapshot().Audit {
		actions[a.Action] = true
		if strings.Contains(a.Target, "unknown-sensitive-name") || strings.Contains(a.Target, "example.org") || strings.Contains(a.Actor, op) {
			t.Fatal("secret or raw argument in audit", a)
		}
	}
	for _, action := range []string{"automation.tool.attempt", "automation.tool.success", "automation.tool.denied"} {
		if !actions[action] {
			t.Fatal("missing audit", action)
		}
	}

	keys := st.AutomationKeys("admin", 1)
	for _, k := range keys {
		if k.Name == "test" {
			if e = st.RevokeAutomationKey("admin", k.ID); e != nil {
				t.Fatal(e)
			}
		}
	}
	if w := req("/api/v1/automation/network_status", key, "", "{}"); w.Code != 401 {
		t.Fatal(w.Code)
	}
}
