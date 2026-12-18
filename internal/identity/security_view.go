package identity

import (
	"bytes"
	_ "embed"
	"html/template"
	"net/http"
)

// SecurityView contains only fields needed by the account security templates.
type SecurityView struct {
	Title, Section, User, CSRF, Notice, Error            string
	Admin, Workspace, Enabled, Required, CanManagePolicy bool
	Remaining                                            int
	Secret                                               string
	Codes                                                []string
}

// SecurityContent is shared with the controller's signed-in dashboard layout.
//
//go:embed security.html
var SecurityContent string

var securityTemplate = template.Must(template.Must(template.New("security").Parse(SecurityContent)).Parse(`<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{{.Title}} · Tunnelbun</title>
    <link rel="stylesheet" href="/style.css">
    <link rel="icon" type="image/svg+xml" href="/brand/favicon.svg">
</head>
<body>
    <a class="skip" href="#main">Skip to content</a>
    <header class="top">
        <a class="brand" href="/"><img src="/brand/bun-icon.svg" alt="" width="40" height="40"><span>tunnelbun</span></a>
        {{if .CSRF}}
        <div class="account">
            <span>{{.User}}</span>
            <form method="post" action="/account/security">
                <input type="hidden" name="csrf" value="{{.CSRF}}">
                <button class="quiet" name="action" value="sign-out">Sign out</button>
            </form>
        </div>
        {{end}}
    </header>
    <main id="main" class="security-standalone" tabindex="-1">
        {{if .Error}}<aside class="error" role="alert"><strong>Action not completed</strong><p>{{.Error}}</p></aside>{{end}}
        {{template "security-content" .}}
    </main>
</body>
</html>`))

func (p *Provider) securityRender(w http.ResponseWriter, v SecurityView, status int) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if v.Workspace && len(v.Codes) == 0 && p.RenderAccountSecurity != nil {
		p.RenderAccountSecurity(w, v, status)
		return
	}
	// Mandatory enrollment and recovery-code display must not present an
	// authenticated workspace (recovery codes are shown after session revocation).
	var b bytes.Buffer
	if err := securityTemplate.Execute(&b, v); err != nil {
		http.Error(w, "Unavailable", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes())
}
