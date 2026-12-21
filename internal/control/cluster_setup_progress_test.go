package control

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestClusterSetupProgressExpiry(t *testing.T) {
	now := time.Now()
	manager := appManager{}
	report := clusterSetupProgress{Phase: "namespace", Status: "running", Seen: now.Add(-clusterSetupTTL)}
	c := manager.expire(appConnector{Setup: report}, now)
	if c.Setup.Message() != "" {
		t.Fatal("expired setup report was retained in view")
	}
	report.Seen = now
	c = manager.expire(appConnector{Setup: report}, now)
	if c.Setup.Message() == "" {
		t.Fatal("recent progress missing")
	}
}

func TestLocalSetupLinksAndBlockedCatalogue(t *testing.T) {
	v := appView{
		HostID: strings.Repeat("a", 43),
		Token:  strings.Repeat("b", 43),
		Issuer: "https://controller.local:8443",
	}
	for _, test := range []struct {
		ai, gpu bool
		mode    string
	}{
		{false, false, "cluster"},
		{true, false, "ai-cluster"},
		{true, true, "gpu"},
	} {
		v.AIConnect, v.GPUConnect = test.ai, test.gpu
		command := v.LocalLaunchCommand(true)
		if !strings.Contains(command, "CONNECTOR='"+v.HostID+"'") || !strings.Contains(command, "CONTROLLER='"+v.Issuer+"'") ||
			!strings.Contains(command, "MODE="+test.mode) || strings.Contains(command, "REGISTER=1") ||
			strings.Contains(command, v.Token) || strings.Contains(v.LocalLaunchCommand(false), "provision-local-gpu") ||
			(strings.Contains(command, "provision-local-gpu") != test.gpu) {
			t.Fatalf("unexpected launch command for %s: %s", test.mode, command)
		}
		link := v.LocalSetupURL()
		u, err := url.Parse(link)
		if err != nil || u.Host != "127.0.0.1:8765" || u.Scheme != "http" ||
			u.Query().Get("connector") != v.HostID || u.Query().Get("controller") != v.Issuer ||
			u.Query().Get("mode") != test.mode || len(u.Query()) != 3 || strings.Contains(link, v.Token) {
			t.Fatalf("invalid local setup link for mode %s", test.mode)
		}
	}

	// A ready cluster under strict retention must not advertise a generic
	// deployment action that the server refuses. The Private AI entry remains.
	v = appView{
		ZDR: true,
		Selected: appConnector{
			ID: strings.Repeat("a", 43), Name: "local", Fresh: true, Healthy: true,
		},
		Presets: appPresets,
	}
	var rendered bytes.Buffer
	if err := templates.ExecuteTemplate(&rendered, "applications.html", v); err != nil {
		t.Fatal(err)
	}
	body := rendered.String()
	if !strings.Contains(body, "Open Private AI") ||
		strings.Contains(body, "Configure PostgreSQL") ||
		strings.Contains(body, "Search Docker Hub") {
		t.Fatal("blocked generic application actions are visible")
	}
}
