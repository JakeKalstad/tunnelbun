package control

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"tunnelbun/internal/core"
	"tunnelbun/internal/identity"
	"tunnelbun/internal/testfixture"
)

func TestOperationSpecScope(t *testing.T) {
	for _, scope := range []string{"read", "devices", "network"} {
		p := automationSpec(core.AutomationKey{Scope: scope, Owner: "admin", IdentityVersion: 1}, "https://tunnelbun.local:8443", scope == "network")["paths"].(map[string]any)
		_, enroll := p["/api/v1/automation/enroll_device"]
		_, dns := p["/api/v1/automation/set_dns_policy"]
		if enroll != (scope != "read") || dns != (scope == "network") {
			t.Fatalf("wrong documented scope %s", scope)
		}
	}
}
func TestOperationMetricsRequiresKey(t *testing.T) {
	d := t.TempDir()
	st, e := testfixture.OpenNetworks(filepath.Join(d, "state"))
	if e != nil {
		t.Fatal(e)
	}
	pw := filepath.Join(d, "pw")
	if e = os.WriteFile(pw, []byte("a-long-test-password"), 0600); e != nil {
		t.Fatal(e)
	}
	ids, e := identity.Open(filepath.Join(d, "id"), "admin", pw)
	if e != nil {
		t.Fatal(e)
	}
	idp, e := identity.New(ids, "https://tunnelbun.local:8443")
	if e != nil {
		t.Fatal(e)
	}
	s := &Server{store: st, idp: idp, secure: true, automationSlots: make(chan struct{}, 16)}
	token, e := st.CreateAutomationKey("admin", "metrics", "home", "read", 1, 1)
	if e != nil {
		t.Fatal(e)
	}
	mux := http.NewServeMux()
	s.operationRoutes(mux)
	call := func(path, key string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", idp.Issuer+path, nil)
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{"/api/v1/automation/metrics", "/api/v1/automation/openapi.json"} {
		if w := call(path, ""); w.Code != 401 {
			t.Fatal(w.Code)
		}
		if w := call(path, token); w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	w := call("/api/v1/automation/metrics", token)
	if !strings.Contains(w.Body.String(), `tunnelbun_devices_enrolled{network="home"} 0`) || strings.Contains(w.Body.String(), `network="p2p"`) {
		t.Fatal(w.Body.String())
	}
}
