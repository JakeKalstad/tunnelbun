package control

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"tunnelbun/internal/testfixture"
)

func TestHandbookAllGuidesAndLinks(t *testing.T) {
	dir := t.TempDir()
	st, err := testfixture.OpenNetworks(filepath.Join(dir, "networks.json"))
	if err != nil {
		t.Fatal(err)
	}
	pw := filepath.Join(dir, "password")
	if err := os.WriteFile(pw, []byte("handbook-disposable-password"), 0600); err != nil {
		t.Fatal(err)
	}
	h, err := newServer(context.Background(), st, Settings{BaseURL: "http://127.0.0.1:8080", IdentityStore: testIdentity(t, filepath.Join(dir, "identity.json"), pw)})
	if err != nil {
		t.Fatal(err)
	}
	get := func(url string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", url, nil))
		return w
	}
	pages := map[string]string{}
	for _, topic := range topics {
		w := get("/docs/" + topic.ID)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", topic.ID, w.Code, w.Body.String())
		}
		body := w.Body.String()
		if !strings.Contains(body, topic.Title) || !strings.Contains(body, `aria-label="On this page"`) || unexpectedScript(body) {
			t.Fatal("missing or unsafe guide", topic.ID)
		}
		if strings.Contains(body, "[Handbook](") || strings.Contains(body, "```") {
			t.Fatal("unrendered guide markup", topic.ID)
		}
		pages[topic.ID] = body
	}
	for _, topic := range topics {
		raw, err := docText(topic)
		if err != nil {
			t.Fatal(err)
		}
		// Verify the actual rendered body references only existing pages,
		// exact headings and bundled screenshots.
		body, _, err := renderDoc(raw)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`(?:href|src)="/docs/([^"#]+)(?:#([^"]+))?"`).FindAllStringSubmatch(string(body), -1) {
			if strings.HasPrefix(m[1], "images/") {
				w := get("/docs/" + m[1])
				if w.Code != 200 || w.Header().Get("Content-Type") != "image/png" || !strings.HasPrefix(w.Body.String(), "\x89PNG") {
					t.Fatal("missing screenshot", m[1])
				}
			} else {
				target, ok := pages[m[1]]
				if !ok {
					t.Fatal("broken guide link", topic.ID, m[1])
				}
				if m[2] != "" && !strings.Contains(target, `id="`+m[2]+`"`) {
					t.Fatal("broken section link", topic.ID, m[1], m[2])
				}
			}
		}
	}
	for old, newID := range docAliases {
		w := get("/docs/" + old)
		if w.Code != 303 || w.Header().Get("Location") != "/docs/"+newID {
			t.Fatal("alias failed", old, w.Code)
		}
	}
	for _, tc := range []struct{ query, want string }{
		{"Android", "Connect a device"}, {"Could+not+complete%3A+Graphics+support+or+a+GPU+prerequisite+is+not+ready.", "GPU prerequisite not ready"}, {"GPU+memory", "Private AI and ZDR"}, {"pairing", "Pairing unavailable or missing connector"}, {"LDAP", "Identity, OIDC and LDAP"}, {"uninstall", "Operations and removal"}, {"gibberishxyz", "No guide found"},
	} {
		w := get("/docs?q=" + tc.query)
		if w.Code != 200 || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatal(tc.query, w.Code, w.Body.String())
		}
	}
	w := get("/docs/no-such-guide")
	if w.Code != 404 || !strings.Contains(w.Body.String(), "That guide has moved") {
		t.Fatal("missing friendly 404")
	}
	for _, p := range []string{"/docs/images/missing.png", "/docs/images/%2e%2e%2fREADME.md", "/docs/images/overview.svg"} {
		if w := get(p); w.Code != 404 {
			t.Fatal("unexpected asset", p, w.Code)
		}
	}
}

func TestHandbookRendererEscapesContent(t *testing.T) {
	raw := "# Guide\n\n## Example\n\n<script>alert(1)</script> [bad](javascript:alert)\n\n```sh\n</textarea><script>alert(2)</script>\n```\n\n| A | B |\n|---|---|\n| **one** | `two` |\n"
	body, headings, err := renderDoc(raw)
	if err != nil || len(headings) != 1 || headings[0].ID != "example" {
		t.Fatal(err, headings)
	}
	out := string(body)
	for _, bad := range []string{"<script>", "href=\"javascript:", "</textarea><script>"} {
		if strings.Contains(out, bad) {
			t.Fatal("unsafe markup", bad, out)
		}
	}
	for _, good := range []string{"&lt;script&gt;", "&lt;/textarea&gt;", "class=\"copy-command\"", "<table>", "<strong>one</strong>", "<code>two</code>"} {
		if !strings.Contains(out, good) {
			t.Fatal("missing rendering", good, out)
		}
	}
}
