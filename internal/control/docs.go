package control

import (
	"fmt"
	"html/template"
	"net/http"
	"path"
	"strings"
	handbook "tunnelbun/docs"
	"unicode"
)

type docTopic struct {
	ID, Title, Summary, File, Group, Keywords, Action, ActionURL string
}

var topics = []docTopic{
	{"start", "Install and sign in", "Start here if Tunnelbun is new to you. Install it, trust the certificate and sign in.", "getting-started.md", "Get connected", "quick start first install CA HTTPS certificate mDNS login password bootstrap", "Open guided setup", "/start"},
	{"connect", "Connect a device", "Add a phone, computer or TV; share access with someone else.", "connect-device.md", "Get connected", "Android iPhone iOS Windows macOS Linux TV Chromecast Google TV QR code invitation activate WireGuard", "Connect a device", "/connect"},
	{"networks", "Networks and remote access", "Reach home services, configure a gateway, block ads or grant specific access.", "networking.md", "Get connected", "DNS LAN mDNS LTE gateway routing VPN SSH RDP VNC firewall ad blocking discovery", "Open networks", "/networks"},
	{"rtc", "Messages and calls", "Send a message, start a private call and troubleshoot relay connectivity.", "device-messaging.md", "Get connected", "chat video voice inbox notification TURN WebRTC", "Open messages", "/rtc"},
	{"kubernetes", "Kubernetes and Apps", "Create or connect a cluster, deploy a database and manage applications.", "cluster-applications.md", "Run your own software", "k3d minikube kubectl context connector pairing postgres redis rabbitmq PVC catalogue publish ports", "Open Kubernetes", "/clusters"},
	{"private-ai", "Private AI and ZDR", "Run Pipkin and a local model, get unstuck and manage workspace files.", "v1-ai-quickstart.md", "Run your own software", "GPU NVIDIA CUDA VRAM memory minikube model Qwen vLLM Pipkin pairing resume port 8787 cross origin retention", "Set up Private AI", "/quickstart-ai"},
	{"agents", "Managed agents", "Run a local agent with an isolated network or a managed workload.", "automation.md", "Run your own software", "Hermes LangGraph GPU service execution host stop revoke systemd", "Open Agents", "/agents"},
	{"api", "REST API and MCP", "Discover tools, issue keys and automate supported workflows.", "controller-automation.md", "Run your own software", "automation API MCP OAuth bearer scope key audit OpenAPI JSON", "Open automation", "/automation"},
	{"troubleshoot", "Get unstuck", "Find your symptom and the safest next step. Start here before resetting anything.", "troubleshooting.md", "Maintain and recover", "error failed unavailable broken repair timeout uninstall pairing TLS kubeconfig port memory reset", "Open Operations", "/operations"},
	{"identity", "Identity, OIDC and LDAP", "Manage people, access, MFA, recovery and credentials.", "identity-security.md", "Maintain and recover", "LDAP OIDC user group password MFA TOTP recovery code revoke client", "Open People & access", "/identity"},
	{"operations", "Operations and removal", "Check health, upgrade, remove owned resources or uninstall completely.", "operations.md", "Maintain and recover", "delete reset cleanup uninstall audit logs upgrade doctor outage", "Open Operations", "/operations"},
	{"storage", "Database and disaster recovery", "Choose a storage backend; back up, validate and recover state.", "dual-database.md", "Maintain and recover", "SQLite PostgreSQL backup restore encrypted recovery schema marker", "Open Operations", "/operations"},
	{"gpu", "GPU and confinement reference", "Understand native workload limits, hardware and runtime checks.", "managed-gpu.md", "Advanced reference", "NVIDIA GPU UUID Landlock cgroup IPC quotas swap", "Open Agents", "/agents"},
	{"testing", "Test Tunnelbun end to end", "Run the controller, browser and integration acceptance suites.", "user-acceptance.md", "Advanced reference", "tests test-tunnelbun-user JUnit CI report regression playwright", "", ""},
	{"readiness", "Production readiness", "Review the release gates, security tests and remaining limitations.", "production-readiness.md", "Advanced reference", "release scan signing fail closed enterprise review performance", "", ""},
}

// Preserve previously shared in-product help URLs. All canonical guides come
// from one Markdown source, rather than maintaining a second copy of the text.
var docAliases = map[string]string{
	"local": "start", "onboarding": "connect", "linux": "connect",
	"chromecast": "connect", "gateway": "networks", "dns": "networks",
	"remote-access": "networks", "deploy": "operations",
}

type docHeading struct{ ID, Title string }
type docResult struct {
	docTopic
	Section, Anchor string
}
type docGroup struct {
	Title  string
	Topics []docTopic
}
type docsPage struct {
	Layout
	Missing        bool
	Topic, Query   string
	Current        docTopic
	Groups         []docGroup
	Results        []docResult
	Body           template.HTML
	Headings       []docHeading
	Previous, Next *docTopic
}

func docByID(id string) (docTopic, bool) {
	for _, t := range topics {
		if t.ID == id {
			return t, true
		}
	}
	return docTopic{}, false
}
func docByFile(file string) (docTopic, bool) {
	for _, t := range topics {
		if t.File == file {
			return t, true
		}
	}
	return docTopic{}, false
}
func docText(t docTopic) (string, error) {
	b, err := handbook.Files.ReadFile(t.File)
	return string(b), err
}

// All search terms must match; rank title/keywords first, then the body.
// Results can link directly to matching headings, even for failure messages.
func docSearch(query string) []docResult {
	query = strings.TrimPrefix(strings.ToLower(query), "could not complete")
	words := strings.FieldsFunc(query, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	filtered := words[:0]
	for _, word := range words {
		switch word {
		case "the", "a", "an", "is", "or", "to", "and", "its", "it", "of", "for", "was", "did", "could", "not", "s":
			continue
		}
		filtered = append(filtered, word)
	}
	words = filtered
	if len(words) == 0 {
		return nil
	}
	type ranked struct {
		result docResult
		score  int
	}
	var matches []ranked
	for _, t := range topics {
		raw, err := docText(t)
		if err != nil {
			continue
		}
		meta := strings.ToLower(t.Title + " " + t.Summary + " " + t.Keywords + " " + t.ID)
		lower := strings.ToLower(raw)
		score, ok := 0, true
		for _, word := range words {
			if strings.Contains(meta, word) {
				score += 4
			} else if strings.Contains(lower, word) {
				score++
			} else {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		r := docResult{docTopic: t}
		// Prefer the first section containing every term. Do not echo arbitrary
		// source lines/code or any query value into trusted HTML.
		sections := docSections(raw)
		for _, section := range sections {
			text := strings.ToLower(section.Title + " " + section.Text)
			all := true
			for _, word := range words {
				if !strings.Contains(text, word) {
					all = false
					break
				}
			}
			if all {
				r.Section = section.Title
				r.Anchor = section.ID
				score += 2
				break
			}
		}
		matches = append(matches, ranked{r, score})
	}
	// Stable small catalogue; ordered by relevance and then handbook order.
	for i := 1; i < len(matches); i++ {
		for j := i; j > 0 && matches[j].score > matches[j-1].score; j-- {
			matches[j], matches[j-1] = matches[j-1], matches[j]
		}
	}
	out := make([]docResult, 0, len(matches))
	for _, m := range matches {
		out = append(out, m.result)
	}
	return out
}

func (s *Server) docs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("topic")
	if alias, ok := docAliases[id]; ok {
		// An HTTP redirect without a fragment also preserves old client-side
		// fragment links when the target guide contains the corresponding ID.
		http.Redirect(w, r, "/docs/"+alias, http.StatusSeeOther)
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(query) > 200 {
		fail(w, http.StatusBadRequest)
		return
	}
	v := docsPage{Layout: s.layout(r, "Documentation", "docs"), Topic: id, Query: query}
	for _, t := range topics {
		if len(v.Groups) == 0 || v.Groups[len(v.Groups)-1].Title != t.Group {
			v.Groups = append(v.Groups, docGroup{Title: t.Group})
		}
		i := len(v.Groups) - 1
		v.Groups[i].Topics = append(v.Groups[i].Topics, t)
	}
	if id == "" {
		v.Results = docSearch(query)
	} else {
		t, ok := docByID(id)
		if !ok {
			v.Topic = ""
			v.Missing = true
			renderHTML(w, "docs.html", v, http.StatusNotFound)
			return
		}
		raw, err := docText(t)
		if err != nil {
			fail(w, http.StatusInternalServerError)
			return
		}
		v.Current = t
		v.Title = t.Title
		v.Body, v.Headings, err = renderDoc(raw)
		if err != nil {
			fail(w, http.StatusInternalServerError)
			return
		}
		for i, c := range topics {
			if c.ID == id {
				if i > 0 {
					v.Previous = &topics[i-1]
				}
				if i+1 < len(topics) {
					v.Next = &topics[i+1]
				}
				break
			}
		}
	}
	renderHTML(w, "docs.html", v, http.StatusOK)
}

func (s *Server) docImage(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	if path.Base(name) != name || !strings.HasSuffix(name, ".png") {
		fail(w, 404)
		return
	}
	b, err := handbook.Files.ReadFile("assets/screenshots/" + name)
	if err != nil {
		fail(w, 404)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Content-Length", fmt.Sprint(len(b)))
	w.Write(b)
}
