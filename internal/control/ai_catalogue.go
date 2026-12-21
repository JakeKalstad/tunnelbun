package control

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type aiModel struct {
	ID        string          `json:"id"`
	SHA       string          `json:"sha"`
	Pipeline  string          `json:"pipeline_tag"`
	Private   bool            `json:"private"`
	Gated     json.RawMessage `json:"gated"`
	Disabled  bool            `json:"disabled"`
	Tags      []string        `json:"tags"`
	Downloads int             `json:"downloads"`
	Safe      struct {
		Total int64 `json:"total"`
	} `json:"safetensors"`
	Siblings []struct {
		Name string `json:"rfilename"`
		Size int64  `json:"size"`
	} `json:"siblings"`
}

func (m aiModel) Public() bool {
	return hfRepo.MatchString(m.ID) && !m.Private && !m.Disabled && (len(m.Gated) == 0 || string(m.Gated) == "false" || string(m.Gated) == "null")
}
func (m aiModel) License() string {
	for _, t := range m.Tags {
		if strings.HasPrefix(t, "license:") && len(t) < 100 {
			return strings.TrimPrefix(t, "license:")
		}
	}
	return "See model card"
}
func (m aiModel) SizeText() string {
	if m.Safe.Total > 0 {
		return fmt.Sprintf("%.1fB parameters (reported)", float64(m.Safe.Total)/1e9)
	}
	return "Size not reported"
}
func (m aiModel) weights() (int64, bool) {
	if len(m.Siblings) == 0 {
		return 0, false
	}
	var total int64
	exists := false
	for _, f := range m.Siblings {
		if strings.HasSuffix(f.Name, ".safetensors") {
			exists = true
			if f.Size <= 0 {
				return 0, true
			}
			if f.Size > 1<<50 || total > 1<<50-f.Size {
				return 0, true
			}
			total += f.Size
		}
	}
	return total, exists
}

var aiHTTP = &http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func aiJSON(ctx context.Context, endpoint string, out any) error {
	r, e := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if e != nil {
		return e
	}
	r.Header.Set("Accept", "application/json")
	resp, e := aiHTTP.Do(r)
	if e != nil {
		return e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("catalogue HTTP %d", resp.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 2<<20+1))
	if e != nil || len(b) > 2<<20 {
		return fmt.Errorf("catalogue response too large")
	}
	return json.Unmarshal(b, out)
}
func searchAIModels(ctx context.Context, query string) ([]aiModel, error) {
	if !imageSearchRE.MatchString(query) {
		return nil, fmt.Errorf("Enter a model name, such as Qwen or Llama")
	}
	q := url.Values{"search": {query}, "pipeline_tag": {"text-generation"}, "sort": {"downloads"}, "direction": {"-1"}, "limit": {"18"}, "full": {"true"}}
	var models []aiModel
	if e := aiJSON(ctx, "https://huggingface.co/api/models?"+q.Encode(), &models); e != nil {
		return nil, fmt.Errorf("Hugging Face search unavailable; try again or choose a suggested model")
	}
	out := []aiModel{}
	for _, m := range models {
		if m.Public() {
			out = append(out, m)
			if len(out) == 18 {
				break
			}
		}
	}
	return out, nil
}
func resolveAIModel(ctx context.Context, repo, revision string) (aiModel, error) {
	var m aiModel
	if !hfRepo.MatchString(repo) || (revision != "" && !hfRevision.MatchString(revision)) {
		return m, fmt.Errorf("Choose a valid model repository and optional commit")
	}
	path := "https://huggingface.co/api/models/" + repo
	if revision != "" {
		path += "/revision/" + revision
	}
	if e := aiJSON(ctx, path+"?blobs=true", &m); e != nil {
		return m, fmt.Errorf("Could not resolve this public model; check connectivity and model access")
	}
	if m.ID != repo && !strings.EqualFold(m.ID, repo) {
		return m, fmt.Errorf("Model identity did not match")
	}
	if !m.Public() || !hfRevision.MatchString(m.SHA) || (revision != "" && !strings.EqualFold(m.SHA, revision)) {
		return m, fmt.Errorf("Model is gated, private, unavailable or has no verified revision")
	}
	if m.Pipeline != "" && m.Pipeline != "text-generation" {
		return m, fmt.Errorf("Select a text-generation model for this workflow")
	}
	_, safe := m.weights()
	if !safe {
		return m, fmt.Errorf("This model has no supported safetensors weights")
	}
	return m, nil
}
func normalizeAIModel(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "https://huggingface.co/") {
		s = strings.TrimPrefix(s, "https://huggingface.co/")
		s = strings.TrimSuffix(s, "/")
	}
	return s
}

type aiImageChoice struct{ Ref string }

const officialPipkin = "ghcr.io/jakekalstad/pipkin"
const pipkinLatest = officialPipkin + ":latest"

var pipkinReleaseTag = regexp.MustCompile(`^v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

func officialPipkinDigest(ref string) bool {
	return strings.HasPrefix(ref, officialPipkin+"@") && imageDigest.MatchString(ref)
}

func officialPipkinRef(ref string) bool {
	return ref == pipkinLatest || (strings.HasPrefix(ref, officialPipkin+":") && pipkinReleaseTag.MatchString(strings.TrimPrefix(ref, officialPipkin+":")))
}

func (c aiImageChoice) Label() string {
	if c.Ref == pipkinLatest {
		return "Latest published image (resolved on review)"
	}
	if officialPipkinRef(c.Ref) {
		return strings.TrimPrefix(c.Ref, officialPipkin+":")
	}
	return c.Ref
}

// The fixed public registry is the only automatic discovery source. Do not
// follow untrusted pagination URLs, expose credentials, or accept prereleases.
func discoverPipkin(ctx context.Context) ([]aiImageChoice, error) {
	ctx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	token, err := aiRegistryToken(ctx, "https://ghcr.io/token", "ghcr.io", "jakekalstad/pipkin")
	if err != nil {
		return nil, err
	}
	tags := map[string][3]int{}
	last := ""
	for page := 0; page < 8; page++ {
		q := url.Values{"n": {"100"}}
		if last != "" {
			q.Set("last", last)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ghcr.io/v2/jakekalstad/pipkin/tags/list?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		resp, err := aiHTTP.Do(req)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10+1))
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || len(body) > 256<<10 {
			return nil, fmt.Errorf("Pipkin release catalogue unavailable")
		}
		var listing struct {
			Name string
			Tags []string
		}
		if json.Unmarshal(body, &listing) != nil || listing.Name != "jakekalstad/pipkin" || len(listing.Tags) > 100 {
			return nil, fmt.Errorf("Invalid Pipkin release response")
		}
		for _, tag := range listing.Tags {
			m := pipkinReleaseTag.FindStringSubmatch(tag)
			if m == nil {
				continue
			}
			var version [3]int
			for i := range version {
				version[i], _ = strconv.Atoi(m[i+1])
			}
			tags[tag] = version
		}
		if resp.Header.Get("Link") == "" {
			versions := make([]string, 0, len(tags))
			for tag := range tags {
				versions = append(versions, tag)
			}
			sort.Slice(versions, func(i, j int) bool {
				a, b := tags[versions[i]], tags[versions[j]]
				for k := range a {
					if a[k] != b[k] {
						return a[k] > b[k]
					}
				}
				return false
			})
			if len(versions) == 0 {
				return nil, fmt.Errorf("No stable Pipkin releases found")
			}
			out := make([]aiImageChoice, 0, min(20, len(versions)))
			for _, tag := range versions[:min(20, len(versions))] {
				out = append(out, aiImageChoice{officialPipkin + ":" + tag})
			}
			return out, nil
		}
		if len(listing.Tags) == 0 {
			return nil, fmt.Errorf("Invalid Pipkin pagination")
		}
		next := listing.Tags[len(listing.Tags)-1]
		if next <= last || len(next) > 128 || !regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`).MatchString(next) {
			return nil, fmt.Errorf("Invalid Pipkin pagination")
		}
		last = next
	}
	return nil, fmt.Errorf("Pipkin release catalogue exceeded discovery limit")
}

var pipkinCatalogueCache struct {
	sync.Mutex
	choices []aiImageChoice
	until   time.Time
}

func pipkinChoices(ctx context.Context, refresh bool) ([]aiImageChoice, string) {
	// Explicit administrator policy overrides the public catalogue entirely.
	if os.Getenv("TUNNELBUN_AI_PIPKIN_IMAGES") != "" {
		choices := aiImages("TUNNELBUN_AI_PIPKIN_IMAGES")
		if len(choices) == 0 {
			return nil, "Configured Pipkin release list has no valid entries. Correct the controller configuration or use a reviewed digest."
		}
		return choices, ""
	}
	pipkinCatalogueCache.Lock()
	if !refresh && time.Now().Before(pipkinCatalogueCache.until) {
		choices := append([]aiImageChoice(nil), pipkinCatalogueCache.choices...)
		pipkinCatalogueCache.Unlock()
		return choices, ""
	}
	pipkinCatalogueCache.Unlock()
	choices, err := discoverPipkin(ctx)
	if err != nil {
		return []aiImageChoice{{pipkinLatest}}, "Could not load the version list. You may retry or resolve Pipkin’s published latest image during review."
	}
	pipkinCatalogueCache.Lock()
	pipkinCatalogueCache.choices = append([]aiImageChoice(nil), choices...)
	pipkinCatalogueCache.until = time.Now().Add(5 * time.Minute)
	pipkinCatalogueCache.Unlock()
	return choices, ""
}

func aiImages(key string) []aiImageChoice {
	out := []aiImageChoice{}
	for _, s := range strings.FieldsFunc(os.Getenv(key), func(r rune) bool { return r == ',' || r == '\n' }) {
		s = strings.TrimSpace(s)
		if imageDigest.MatchString(s) || validAIImageTag(s) {
			out = append(out, aiImageChoice{s})
		}
		if len(out) >= 12 {
			break
		}
	}
	return out
}

var aiTagImage = regexp.MustCompile(`^(?:(docker\.io|ghcr\.io)/)?([a-z0-9][a-z0-9._-]{0,79}/[a-z0-9][a-z0-9._-]{0,79}):([A-Za-z0-9][A-Za-z0-9_.-]{0,79})$`)
var manifestDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

func validAIImageTag(s string) bool {
	m := aiTagImage.FindStringSubmatch(s)
	return m != nil && (m[3] != "latest" || s == pipkinLatest) && (m[1] != "" || !strings.Contains(strings.Split(m[2], "/")[0], "."))
}
func resolveAIImage(ctx context.Context, ref string) (string, error) {
	if imageDigest.MatchString(ref) {
		return ref, nil
	}
	m := aiTagImage.FindStringSubmatch(ref)
	if m == nil || !validAIImageTag(ref) {
		return "", fmt.Errorf("Select a versioned Docker Hub or GHCR image, or supply a reviewed digest")
	}
	registry, tokenURL, service, prefix := "registry-1.docker.io", "https://auth.docker.io/token", "registry.docker.io", "docker.io/"
	if m[1] == "ghcr.io" {
		registry, tokenURL, service, prefix = "ghcr.io", "https://ghcr.io/token", "ghcr.io", "ghcr.io/"
	}
	token, e := aiRegistryToken(ctx, tokenURL, service, m[2])
	if e != nil {
		return "", e
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+registry+"/v2/"+m[2]+"/manifests/"+m[3], nil)
	if e != nil {
		return "", e
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json")
	resp, e := aiHTTP.Do(req)
	if e != nil {
		return "", fmt.Errorf("Registry manifest unavailable")
	}
	defer resp.Body.Close()
	digest := resp.Header.Get("Docker-Content-Digest")
	if resp.StatusCode != 200 || !manifestDigest.MatchString(digest) {
		return "", fmt.Errorf("Registry did not return an immutable image digest")
	}
	return prefix + m[2] + "@" + digest, nil
}
func aiRegistryToken(ctx context.Context, tokenURL, service, repo string) (string, error) {
	q := url.Values{"service": {service}, "scope": {"repository:" + repo + ":pull"}}
	var token struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if e := aiJSON(ctx, tokenURL+"?"+q.Encode(), &token); e != nil {
		return "", fmt.Errorf("Cannot obtain public registry pull token")
	}
	if token.Token == "" {
		token.Token = token.AccessToken
	}
	if token.Token == "" || len(token.Token) > 16384 || !appClean(token.Token, 16384) {
		return "", fmt.Errorf("Invalid registry token")
	}
	return token.Token, nil
}
func aiChoiceAllowed(ref string, choices []aiImageChoice) bool {
	for _, c := range choices {
		if c.Ref == ref {
			return true
		}
	}
	return false
}

// Defaults are deliberately conservative estimates, not promises about available hardware.
func aiSizing(m aiModel) (ram, length, storage, vram int) {
	ram, length, storage, vram = 8192, 4096, 20, 0
	bytes, _ := m.weights()
	if bytes > 0 {
		gib := int((bytes + (1 << 30) - 1) >> 30)
		if gib > 6 {
			ram = 16384
			length = 2048
		}
		if gib > 14 {
			ram = 32768
		}
		if gib > 40 {
			ram = 65536
		}
		storage = max(20, gib*2+5)
		vram = gib + 2
	}
	return
}
func aiParseStorage(raw string) (int, error) {
	n, e := strconv.Atoi(raw)
	if e != nil || n < 5 || n > 500 {
		return 0, fmt.Errorf("Choose 5–500 GiB model storage")
	}
	return n, nil
}
