package control

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"tunnelbun/internal/testfixture"
)

func TestControllerAutomationParity(t *testing.T) {
	dir := t.TempDir()
	st, e := testfixture.OpenNetworks(filepath.Join(dir, "state"))
	if e != nil {
		t.Fatal(e)
	}
	pw := filepath.Join(dir, "pw")
	if e = os.WriteFile(pw, []byte("a-long-test-password"), 0600); e != nil {
		t.Fatal(e)
	}
	ids := testIdentity(t, filepath.Join(dir, "identity"), pw)
	h, e := newServer(context.Background(), st, Settings{BaseURL: "https://controller.local:8443", IdentityStore: ids})
	if e != nil {
		t.Fatal(e)
	}
	makeKey := func(scope string) string {
		k, e := st.CreateAutomationKey("admin", scope, "home", scope, 1, 1)
		if e != nil {
			t.Fatal(e)
		}
		return k
	}
	old, read, op := makeKey("network"), makeKey("controller-read"), makeKey("controller")
	request := func(method, path, key string, body any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "https://controller.local:8443"+path, strings.NewReader(string(raw)))
		r.Header.Set("Authorization", "Bearer "+key)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	api := func(key, name string, a map[string]string, code int) string {
		w := request("POST", "/api/v1/automation/"+name, key, a)
		if w.Code != code {
			t.Fatalf("%s: got %d want %d: %s", name, w.Code, code, w.Body.String())
		}
		return w.Body.String()
	}
	mcp := func(key, name string, a map[string]string, failed bool) string {
		w := request("POST", "/mcp", key, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": a}})
		var r struct {
			Result struct {
				IsError bool
				Content []struct{ Text string }
			}
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil || r.Result.IsError != failed || len(r.Result.Content) != 1 {
			t.Fatalf("MCP %s: %d %s", name, w.Code, w.Body.String())
		}
		return r.Result.Content[0].Text
	}
	empty := map[string]string{}
	for _, key := range []string{old, read, op} {
		rest := request("GET", "/api/v1/automation/tools", key, nil)
		m := request("POST", "/mcp", key, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
		spec := request("GET", "/api/v1/automation/openapi.json", key, nil)
		var r struct{ Tools []automationTool }
		var mr struct {
			Result struct{ Tools []automationTool }
		}
		if json.Unmarshal(rest.Body.Bytes(), &r) != nil || json.Unmarshal(m.Body.Bytes(), &mr) != nil || len(r.Tools) != len(mr.Result.Tools) {
			t.Fatal("discovery mismatch")
		}
		for i, tool := range r.Tools {
			if tool.Name != mr.Result.Tools[i].Name || !strings.Contains(spec.Body.String(), "/api/v1/automation/"+tool.Name) {
				t.Fatal("catalog mismatch", tool.Name)
			}
		}
	}
	api(old, "list_networks", empty, 403)
	api(read, "compute_inventory", empty, 200)
	api(read, "create_network", empty, 403)
	mcp(read, "register_cluster", map[string]string{"name": "test"}, true)
	a := map[string]string{"network": "api-test", "name": "API test", "description": "", "prefix": "10.222.0.0/24", "prefix6": ""}
	api(op, "create_network", a, 200)
	if !strings.Contains(mcp(read, "list_networks", empty, false), "api-test") {
		t.Fatal("MCP did not observe REST mutation")
	}
	api(op, "network_policy", map[string]string{"network": "api-test", "extra": "x"}, 400)
	mcp(op, "replace_network_dns", map[string]string{"network": "api-test", "block": "example.test", "allow": "", "confirm": "api-test"}, false)
	if !strings.Contains(api(read, "network_policy", map[string]string{"network": "api-test"}, 200), "example.test") {
		t.Fatal("REST did not observe MCP mutation")
	}
	var reg struct{ ID string }
	if e = json.Unmarshal([]byte(api(op, "register_cluster", map[string]string{"name": "test-cluster"}, 200)), &reg); e != nil || reg.ID == "" {
		t.Fatal(e, reg)
	}
	if !strings.Contains(mcp(read, "compute_inventory", empty, false), reg.ID) {
		t.Fatal("missing registration")
	}
	api(op, "restart_application", map[string]string{"connector": reg.ID, "name": "test", "uid": "stale", "confirm": "test"}, 409)
	// Simulate an already locally approved connector, using the actual poll
	// route. The MCP operation must be delivered to that same connector.
	connectorToken, e := st.IssueLegacyClusterToken(reg.ID, "admin")
	if e != nil {
		t.Fatal(e)
	}
	pollPath := "/api/v1/cluster-connectors/" + reg.ID + "/poll"
	p := appPoll{Cluster: "dev", Namespace: "tb-apps", Healthy: true, Diagnostic: appDiagnostic{Context: "dev", Endpoint: "https://127.0.0.1:6443"}, Apps: []appReport{{Name: "test", Preset: "nginx", Image: "nginxinc/nginx-unprivileged:1.28-alpine", UID: "test-uid", Port: 8080, Replicas: 1, Ready: 1, Service: true}}}
	if w := request("POST", pollPath, connectorToken, p); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if !strings.Contains(api(read, "compute_inventory", empty, 200), "test-uid") {
		t.Fatal("reported application missing")
	}
	mcp(op, "restart_application", map[string]string{"connector": reg.ID, "name": "test", "uid": "test-uid", "confirm": "test"}, false)
	w := request("POST", pollPath, connectorToken, p)
	var result struct{ Job *appJob }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Job == nil || result.Job.Action != "restart" || result.Job.UID != "test-uid" {
		t.Fatal(w.Code, w.Body.String())
	}
	api(op, "delete_application", map[string]string{"connector": reg.ID, "name": "test", "uid": "test-uid", "confirm": "test"}, 409)
	p.Result = &appResult{ID: result.Job.ID, Status: "applied"}
	if w = request("POST", pollPath, connectorToken, p); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	api(op, "delete_application", map[string]string{"connector": reg.ID, "name": "test", "uid": "stale", "confirm": "test"}, 409)
	api(op, "scale_application", map[string]string{"connector": reg.ID, "name": "test", "uid": "test-uid", "replicas": "0", "confirm": "test"}, 200)

	api(op, "revoke_cluster", map[string]string{"connector": reg.ID, "confirm": "wrong"}, 403)
	mcp(op, "revoke_cluster", map[string]string{"connector": reg.ID, "confirm": reg.ID}, false)
	api(op, "delete_network", map[string]string{"network": "home", "confirm": "home"}, 400)
	api(op, "delete_network", map[string]string{"network": "api-test", "confirm": "api-test"}, 200)
	for _, k := range st.AutomationKeys("admin", 1) {
		if k.Scope == "controller" {
			if e = st.RevokeAutomationKey("admin", k.ID); e != nil {
				t.Fatal(e)
			}
		}
	}
	api(op, "list_networks", empty, 401)
	// A directly inserted controller key owned by a regular account must fail
	// even if the database credential itself is otherwise valid.
	if e = ids.AddUser("admin", "ordinary", "", "", "a-long-test-password"); e != nil {
		t.Fatal(e)
	}
	if e = ids.AddGroup("admin", "tunnelbun-home", ""); e != nil {
		t.Fatal(e)
	}
	if e = ids.EditUser("admin", "ordinary", "", "", "", []string{"tunnelbun-home"}, false); e != nil {
		t.Fatal(e)
	}
	u, _ := ids.User("ordinary")
	bad, e := st.CreateAutomationKey("ordinary", "bad", "home", "controller", 1, u.Version)
	if e != nil {
		t.Fatal(e)
	}
	api(bad, "compute_inventory", empty, 401)
}
