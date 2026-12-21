package identity

import (
	"net/url"
	"regexp"
	"strings"

	"tunnelbun/internal/core"
)

// Only known, safe GET destinations may be carried through login. Never
// forward POST bodies, arbitrary URLs, OIDC requests, credentials or drafts.
var browserPages = map[string]bool{
	"/": true, "/start": true, "/networks": true, "/devices": true,
	"/my-devices": true, "/audit": true, "/dns": true, "/identity": true,
	"/access-policy": true, "/applications": true, "/clusters": true,
	"/gpu-setup": true, "/quickstart-ai": true, "/agents": true,
	"/capabilities": true, "/privacy": true, "/relay": true,
	"/connect": true, "/activate": true, "/onboarding": true,
	"/automation": true, "/rtc": true, "/account/security": true,
	"/join": true, "/remote-access": true, "/operations": true,
}

var browserHint = regexp.MustCompile("^[A-Za-z0-9_.-]{1,128}$")

// BrowserReturn validates again on login POST, not only when issuing a link.
// A canonical relative path is rebuilt, and only ordinary navigation hints
// survive; no raw redirect or query is ever echoed into Location.
func BrowserReturn(raw string) string {
	if len(raw) > 2048 || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.ContainsAny(raw, "\\\r\n\t") {
		return ""
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.IsAbs() || u.Host != "" || u.User != nil || u.Fragment != "" || u.RawPath != "" {
		return ""
	}
	path := u.Path
	if !browserPages[path] {
		parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
		if len(parts) < 2 || len(parts) > 3 || parts[0] != "networks" || !core.ValidNetworkID(parts[1]) {
			return ""
		}
		if len(parts) == 3 && parts[2] != "setup" && parts[2] != "discovery" {
			return ""
		}
	}
	q := url.Values{}
	for _, k := range []string{"network", "connector", "goal", "tab", "intent", "setup", "step", "capability", "guided", "legacy", "create", "platform", "page", "device", "mode", "runbook"} {
		if vals := u.Query()[k]; len(vals) == 1 && browserHint.MatchString(vals[0]) {
			q.Set(k, vals[0])
		}
	}
	if len(q) != 0 {
		return path + "?" + q.Encode()
	}
	return path
}

// BrowserLoginURL is for interactive pages only, never a bearer/JSON endpoint.
func BrowserLoginURL(next string, retry bool) string {
	q := url.Values{}
	if dest := BrowserReturn(next); dest != "" && dest != "/" {
		q.Set("return_to", dest)
	}
	if retry {
		q.Set("retry", "1")
	}
	if len(q) == 0 {
		return "/login"
	}
	return "/login?" + q.Encode()
}
