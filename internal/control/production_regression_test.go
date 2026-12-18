package control

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"tunnelbun/internal/identity"
	"tunnelbun/internal/testfixture"
)

func TestAutomationIdentityVersionAndLimits(t *testing.T) {
	dir := t.TempDir()
	st, e := testfixture.OpenNetworks(filepath.Join(dir, "state"))
	if e != nil {
		t.Fatal(e)
	}
	pw := filepath.Join(dir, "pw")
	if e = os.WriteFile(pw, []byte("a-long-test-password"), 0600); e != nil {
		t.Fatal(e)
	}
	ids, e := identity.Open(filepath.Join(dir, "id"), "admin", pw)
	if e != nil {
		t.Fatal(e)
	}
	p, e := identity.New(ids, "https://tunnelbun.local:8443")
	if e != nil {
		t.Fatal(e)
	}
	s := &Server{store: st, idp: p, secure: true, automationSlots: make(chan struct{}, 16)}
	token, e := st.CreateAutomationKey("admin", "agent", "home", "network", 1, 1)
	if e != nil {
		t.Fatal(e)
	}
	auth := func() bool {
		r := httptest.NewRequest("POST", p.Issuer+"/mcp", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		_, ok := s.automationAuth(httptest.NewRecorder(), r)
		return ok
	}
	if !auth() {
		t.Fatal("new key rejected")
	}
	if e = ids.EditUser("admin", "admin", "Admin", "", "", []string{identity.AdminGroup}, false); e != nil {
		t.Fatal(e)
	}
	if auth() {
		t.Fatal("old identity generation accepted")
	}
	for i := 0; i < 120; i++ {
		if !s.allowAutomationRequest("limit") {
			t.Fatal("premature rate limit", i)
		}
	}
	if s.allowAutomationRequest("limit") {
		t.Fatal("rate limit bypassed")
	}
}
func TestAutomationRejectsNullArguments(t *testing.T) {
	for _, raw := range []string{`null`, `{"block":null}`, `{"block":123}`, `[]`} {
		var v stringArguments
		if json.Unmarshal([]byte(raw), &v) == nil {
			t.Fatal("accepted", raw)
		}
	}
	var v stringArguments
	if e := json.Unmarshal([]byte(`{"block":""}`), &v); e != nil {
		t.Fatal(e)
	}
}
func TestMCPVersionAndRequestValidation(t *testing.T) {
	dir := t.TempDir()
	st, e := testfixture.OpenNetworks(filepath.Join(dir, "state"))
	if e != nil {
		t.Fatal(e)
	}
	pw := filepath.Join(dir, "pw")
	if e = os.WriteFile(pw, []byte("a-long-test-password"), 0600); e != nil {
		t.Fatal(e)
	}
	ids, e := identity.Open(filepath.Join(dir, "id"), "admin", pw)
	if e != nil {
		t.Fatal(e)
	}
	p, e := identity.New(ids, "https://tunnelbun.local:8443")
	if e != nil {
		t.Fatal(e)
	}
	s := &Server{store: st, idp: p, secure: true, automationSlots: make(chan struct{}, 16)}
	key, e := st.CreateAutomationKey("admin", "mcp", "home", "read", 1, 1)
	if e != nil {
		t.Fatal(e)
	}
	call := func(body, version, contentType string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", p.Issuer+"/mcp", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+key)
		r.Header.Set("MCP-Protocol-Version", version)
		r.Header.Set("Content-Type", contentType)
		w := httptest.NewRecorder()
		s.mcp(w, r)
		return w
	}
	if w := call(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`, "", "application/json"); w.Code != 200 || !strings.Contains(w.Body.String(), `"protocolVersion":"2025-06-18"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := call(`{"jsonrpc":"2.0","id":null,"method":"ping"}`, "", "application/json"); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if w := call(`{"jsonrpc":"2.0","method":"notifications/initialized"}`, "unknown", "application/json"); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if w := call(`{"jsonrpc":"2.0","id":1,"method":"ping"}`, "", "text/plain"); w.Code != 415 {
		t.Fatal(w.Code)
	}
}
