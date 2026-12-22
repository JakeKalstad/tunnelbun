package control

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

type appDiagnostic struct {
	ClusterUID          string `json:"cluster_uid,omitempty"`
	Context             string `json:"context"`
	Endpoint            string `json:"endpoint"`
	Code                string `json:"code"`
	Expiry              int64  `json:"expiry"`
	GenerateCredentials bool   `json:"generate_credentials"`
}

func (d appDiagnostic) ContextCommand() string {
	if d.Context == "" {
		return "YOUR_CONTEXT"
	}
	return sh(d.Context)
}

func (d appDiagnostic) ExpiryText() string {
	if d.Expiry == 0 {
		return "Unknown"
	}
	return time.Unix(d.Expiry, 0).UTC().Format("2006-01-02 15:04 UTC")
}

var appDiagnostics = map[string]string{
	"storage":     "No default StorageClass was assigned. Run kubectl get storageclass on the management machine and configure storage.",
	"setup":       "Local connector setup has not finished. Complete setup on the Kubernetes management machine.",
	"auth":        "The Kubernetes token was rejected. Stop the connector, run renew, then restart it.",
	"rbac":        "Kubernetes denied access. Verify the context, namespace and connector RoleBinding.",
	"missing":     "A required Kubernetes resource or API is missing. Verify the context and namespace.",
	"tls":         "TLS verification failed. Check cluster identity and its CA. Do not disable verification.",
	"timeout":     "Kubernetes API timed out. Check cluster availability and API endpoint.",
	"unreachable": "Kubernetes API unreachable. Check that the cluster is running and its address has not changed.",
	"inventory":   "Managed inventory could not be validated. Run doctor and inspect the local deployments and services.",
	"conflict":    "A resource already exists or changed. Inspect it locally; no resource is overwritten.",
	"invalid":     "Kubernetes rejected the request. Check workload admission policy, quota and configuration.",
	"rate":        "Kubernetes rate limited the request. Wait and retry.",
	"api":         "Kubernetes returned an API error. Check cluster readiness and connector diagnostics.",
}

func (d appDiagnostic) Message() string { return appDiagnostics[d.Code] }
func validDiagnostic(d appDiagnostic) bool {
	if d.ClusterUID != "" && !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).MatchString(d.ClusterUID) {
		return false
	}
	if !appClean(d.Context, 200) || !appClean(d.Endpoint, 512) || d.Expiry < 0 || d.Expiry > 4102444800 {
		return false
	}
	if d.Endpoint != "" {
		u, e := url.Parse(d.Endpoint)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			return false
		}
	}
	return d.Code == "" || appDiagnostics[d.Code] != ""
}
func credentialSecret(name string) string { return "tb-" + name + "-credentials" }

var appSecretName = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

func officialPresetImage(preset, image string) bool {
	switch preset {
	case "postgres", "redis", "rabbitmq", "mariadb":
	default:
		return false
	}
	repo, _, ok := strings.Cut(image, "@")
	if !ok {
		i := strings.LastIndex(image, ":")
		if i < 0 {
			return false
		}
		repo = image[:i]
	}
	return repo == preset || repo == "library/"+preset || repo == "docker.io/library/"+preset
}

// Public Docker Hub discovery is explicit, never forwards credentials, and
// never accepts a caller-supplied host, scheme, path traversal or redirects.
type imageRepo struct {
	Name, Description string
	Official          bool
}
type imageTag struct{ Name, Image string }

var repoNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,79}(/[a-z0-9][a-z0-9._-]{0,79})?$`)
var imageSearchRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9 ._/-]{0,79}$`)
var tagRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
var hubClient = &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func hubJSON(ctx context.Context, path string, out any) error {
	req, e := http.NewRequestWithContext(ctx, "GET", "https://hub.docker.com"+path, nil)
	if e != nil {
		return e
	}
	req.Header.Set("Accept", "application/json")
	res, e := hubClient.Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("Docker Hub returned HTTP %d", res.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, 1<<20+1))
	if e != nil || len(b) > 1<<20 {
		return fmt.Errorf("Docker Hub response unavailable")
	}
	return json.Unmarshal(b, out)
}
func searchHub(ctx context.Context, query string) ([]imageRepo, error) {
	if !imageSearchRE.MatchString(query) {
		return nil, fmt.Errorf("Enter an image or publisher name, e.g. postgres or nginx")
	}
	var data struct {
		Results []struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			Official    bool   `json:"is_official"`
		} `json:"results"`
	}
	q := url.Values{"query": {query}, "page_size": {"15"}}
	if e := hubJSON(ctx, "/v2/search/repositories/?"+q.Encode(), &data); e != nil {
		return nil, e
	}
	result := []imageRepo{}
	seen := map[string]bool{}
	for _, v := range data.Results {
		if !repoNameRE.MatchString(v.Name) || seen[v.Name] {
			continue
		}
		seen[v.Name] = true
		desc := strings.Join(strings.Fields(v.Description), " ")
		if len(desc) > 240 {
			desc = desc[:240]
		}
		result = append(result, imageRepo{v.Name, desc, v.Official})
		if len(result) >= 15 {
			break
		}
	}
	sort.SliceStable(result, func(i, j int) bool { return result[i].Official && !result[j].Official })
	return result, nil
}
func hubTags(ctx context.Context, repo string) ([]imageTag, error) {
	if !repoNameRE.MatchString(repo) {
		return nil, fmt.Errorf("Invalid Docker Hub repository")
	}
	namespace, name, ok := strings.Cut(repo, "/")
	if !ok {
		namespace, name = "library", repo
	}
	var data struct {
		Results []struct {
			Name string `json:"name"`
		} `json:"results"`
	}
	if e := hubJSON(ctx, "/v2/namespaces/"+namespace+"/repositories/"+name+"/tags?page_size=25", &data); e != nil {
		if e = hubJSON(ctx, "/v2/repositories/"+namespace+"/"+name+"/tags?page_size=25", &data); e != nil {
			return nil, e
		}
	}
	out := []imageTag{}
	seen := map[string]bool{}
	for _, r := range data.Results {
		if !tagRE.MatchString(r.Name) || seen[r.Name] || r.Name == "latest" {
			continue
		}
		img := repo + ":" + r.Name
		if !validAppImage(img) {
			continue
		}
		seen[r.Name] = true
		out = append(out, imageTag{r.Name, img})
		if len(out) >= 25 {
			break
		}
	}
	return out, nil
}
func cataloguePreset(image string) string {
	repo := image
	if i := strings.LastIndex(repo, ":"); i >= 0 {
		repo = repo[:i]
	}
	repo = strings.TrimPrefix(strings.TrimPrefix(repo, "docker.io/"), "library/")
	for _, p := range appPresets {
		if p.Key != "custom" && strings.Split(p.Image, ":")[0] == repo {
			return p.Key
		}
	}
	return "custom"
}

func (v appView) Field(name, fallback string) string {
	if v.Draft != nil && v.Draft.Has(name) {
		return v.Draft.Get(name)
	}
	return fallback
}
func (v appView) DefaultName() string {
	base := v.Preset.Key
	if base == "custom" {
		return ""
	}
	used := map[string]bool{}
	for _, a := range v.Selected.Apps {
		used[a.Name] = true
	}
	if !used[base] {
		return base
	}
	for i := 2; i <= 33; i++ {
		n := fmt.Sprintf("%s-%d", base, i)
		if !used[n] {
			return n
		}
	}
	return base
}
func (v appView) CredentialDefault() string {
	if v.Selected.Diagnostic.GenerateCredentials && v.Preset.SecretKeys != "" && officialPresetImage(v.Preset.Key, v.Image) {
		return "auto"
	}
	return "existing"
}
func (v appView) RepoName() string {
	image := v.Image
	if i := strings.LastIndex(image, ":"); i >= 0 {
		image = image[:i]
	}
	image = strings.TrimPrefix(image, "docker.io/")
	if repoNameRE.MatchString(image) {
		return image
	}
	return ""
}
func (a appReport) PasswordKey() string {
	switch a.Preset {
	case "postgres":
		return "POSTGRES_PASSWORD"
	case "redis":
		return "REDIS_PASSWORD"
	case "rabbitmq":
		return "RABBITMQ_DEFAULT_PASS"
	case "mariadb":
		return "MARIADB_ROOT_PASSWORD"
	}
	return ""
}
