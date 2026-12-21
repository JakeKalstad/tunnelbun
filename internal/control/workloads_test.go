package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"tunnelbun/internal/core"
	"tunnelbun/internal/testfixture"
)

func TestExecutionHostRoutes(t *testing.T) {
	dir := t.TempDir()
	st, err := testfixture.OpenNetworks(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	pw := filepath.Join(dir, "password")
	if err = os.WriteFile(pw, []byte("a-long-test-password"), 0600); err != nil {
		t.Fatal(err)
	}
	handler, err := newServer(context.Background(), st, Settings{BaseURL: "https://controller.local:8443", IdentityStore: testIdentity(t, filepath.Join(dir, "identity.json"), pw)})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body, token string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://controller.local:8443"+path, strings.NewReader(body))
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		if method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if w := request("GET", "/agents", "", "", nil); w.Code != 303 || !strings.HasPrefix(w.Header().Get("Location"), "/login?") {
		t.Fatal(w.Code)
	}
	login := request("GET", "/login", "", "", nil)
	csrfRE := regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	csrf := csrfRE.FindStringSubmatch(login.Body.String())[1]
	response := request("POST", "/login", url.Values{"username": {"admin"}, "password": {"a-long-test-password"}, "csrf": {csrf}}.Encode(), "", login.Result().Cookies()[0])
	var session *http.Cookie
	for _, c := range response.Result().Cookies() {
		if c.Name == "tunnelbun_session" && c.Value != "" {
			session = c
		}
	}
	if session == nil {
		t.Fatal("missing login")
	}
	page := request("GET", "/agents", "", "", session)
	if page.Code != 200 || !strings.Contains(page.Body.String(), "Connect an execution host") {
		t.Fatal(page.Code, page.Body.String())
	}
	csrf = csrfRE.FindStringSubmatch(page.Body.String())[1]
	if w := request("POST", "/agents", "action=register&name=bad&csrf=wrong", "", session); w.Code != 403 {
		t.Fatal(w.Code)
	}
	w := request("POST", "/agents", url.Values{"action": {"register"}, "name": {"worker"}, "csrf": {csrf}}.Encode(), "", session)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	creds := regexp.MustCompile(`readonly value="([A-Za-z0-9_-]{43})"`).FindAllStringSubmatch(w.Body.String(), -1)
	if len(creds) != 2 {
		t.Fatal("missing one-time credentials")
	}
	id, token := creds[0][1], creds[1][1]
	path := "/api/v1/execution-hosts/" + id + "/poll"
	gen := "0123456789abcdef0123456789abcdef"
	report := `{"workloads":[{"name":"inference","generation":"` + gen + `","state":"inactive"}]}`
	if w = request("POST", path, report, "wrong", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w = request("POST", path, report, token, nil); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	form := url.Values{"action": {"running"}, "name": {"inference"}, "generation": {gen}, "host": {id}, "csrf": {csrf}}
	if w = request("POST", "/agents", form.Encode(), "", session); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = request("POST", path, report, token, nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	var result struct {
		Workloads []core.Workload `json:"workloads"`
	}
	if err = json.Unmarshal(w.Body.Bytes(), &result); err != nil || len(result.Workloads) != 1 || result.Workloads[0].Desired != "running" {
		t.Fatal(err, w.Body.String())
	}
	w = request("GET", "/agents", "", "", session)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Requested state: <strong>running") || strings.Contains(w.Body.String(), token) {
		t.Fatal(w.Code, "incorrect dashboard")
	}
}
