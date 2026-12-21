package identity

import "testing"

func TestBrowserReturnAllowlist(t *testing.T) {
	for raw, want := range map[string]string{
		"/remote-access?network=home&token=secret":                   "/remote-access?network=home",
		"/operations?runbook=backup-restore&secret=ignored":          "/operations?runbook=backup-restore",
		"/applications?connector=abc&intent=private-ai&token=secret": "/applications?connector=abc&intent=private-ai",
		"/networks/home/setup?step=dns":                              "/networks/home/setup?step=dns",
		"/quickstart-ai?draft=secret&network=home":                   "/quickstart-ai?network=home",
		"/identity?tab=groups&tab=other":                             "/identity",
		"/start?goal=private-ai":                                     "/start?goal=private-ai",
		"https://attacker.invalid":                                   "", "//attacker.invalid": "", "/\\attacker.invalid": "",
		"/%2f%2fattacker.invalid": "", "/%5cattacker.invalid": "", "/networks/../setup": "",
		"/login": "", "/oidc/authorize": "", "/api/v1/nodes/x/config": "", "/networks/create/other": "",
		"/applications\r\nLocation: https://attacker.invalid": "",
	} {
		if got := BrowserReturn(raw); got != want {
			t.Errorf("BrowserReturn(%q)=%q, want %q", raw, got, want)
		}
	}
}
