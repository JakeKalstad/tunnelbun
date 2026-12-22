package control

import (
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"tunnelbun/internal/core"
)

func TestAICatalogueResolution(t *testing.T) {
	old := aiHTTP
	defer func() { aiHTTP = old }()
	revision := strings.Repeat("a", 40)
	digest := "sha256:" + strings.Repeat("b", 64)
	aiHTTP = &http.Client{Transport: hubTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" {
			t.Fatal("insecure request")
		}
		body := ""
		h := make(http.Header)
		switch r.URL.Host + r.URL.Path {
		case "huggingface.co/api/models":
			if r.URL.Query().Get("search") != "Qwen" || r.Header.Get("Authorization") != "" {
				t.Fatal(r.URL)
			}
			body = `[{"id":"Qwen/Qwen3-0.6B","gated":false},{"id":"org/private","private":true},{"id":"org/gated","gated":"auto"}]`
		case "huggingface.co/api/models/Qwen/Qwen3-0.6B", "huggingface.co/api/models/Qwen/Qwen3-0.6B/revision/" + revision:
			body = `{"id":"Qwen/Qwen3-0.6B","sha":"` + revision + `","gated":false,"pipeline_tag":"text-generation","tags":["license:apache-2.0"],"safetensors":{"total":600000000},"siblings":[{"rfilename":"model.safetensors","size":1200000000}]}`
		case "auth.docker.io/token", "ghcr.io/token":
			if !strings.HasSuffix(r.URL.Query().Get("scope"), ":pull") {
				t.Fatal(r.URL)
			}
			body = `{"token":"test-pull-token"}`
		case "registry-1.docker.io/v2/vllm/vllm-openai/manifests/v0.14.0", "ghcr.io/v2/example/pipkin/manifests/v1":
			if r.Method != "HEAD" || r.Header.Get("Authorization") != "Bearer test-pull-token" {
				t.Fatal(r)
			}
			h.Set("Docker-Content-Digest", digest)
		default:
			t.Fatal("Unexpected request", r.URL)
		}
		return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	ctx := context.Background()
	models, e := searchAIModels(ctx, "Qwen")
	if e != nil || len(models) != 1 {
		t.Fatal(models, e)
	}
	m, e := resolveAIModel(ctx, models[0].ID, "")
	if e != nil || m.SHA != revision || m.License() != "apache-2.0" {
		t.Fatal(m, e)
	}
	if _, e = resolveAIModel(ctx, m.ID, revision); e != nil {
		t.Fatal(e)
	}
	ram, length, storage, vram := aiSizing(m)
	if ram != 8192 || length != 4096 || storage != 20 || vram != 4 {
		t.Fatal(ram, length, storage, vram)
	}
	for _, ref := range []string{"vllm/vllm-openai:v0.14.0", "ghcr.io/example/pipkin:v1"} {
		image, e := resolveAIImage(ctx, ref)
		if e != nil || !strings.HasSuffix(image, digest) {
			t.Fatal(image, e)
		}
	}
	for _, ref := range []string{"https://evil.invalid/foo:1", "evil.invalid/foo:1", "vllm/vllm-openai:latest", "ghcr.io/../pipkin:v1"} {
		if _, e := resolveAIImage(ctx, ref); e == nil {
			t.Fatal("accepted", ref)
		}
	}
	if _, e := resolveAIModel(ctx, "https://evil.invalid", ""); e == nil {
		t.Fatal("accepted URL")
	}
}
func TestAIGuidedPlanAndLifecycle(t *testing.T) {
	v := aiView{Target: "cluster-local", Name: "ai-example", Model: "Qwen/Qwen3-0.6B", Revision: strings.Repeat("a", 40), Memory: "8192", ContextLength: "4096", Retention: "zdr", Context: "kind-dev", PVC: "models", Image: "vllm/vllm-openai@sha256:" + strings.Repeat("b", 64), PipkinImage: "ghcr.io/example/pipkin@sha256:" + strings.Repeat("c", 64), Provision: true, StorageGiB: 25, MinVRAM: 4, ExpectedAPI: "https://127.0.0.1:6443", ConnectorNS: "tb-apps"}
	if e := v.generate(core.Data{}); e != nil {
		t.Fatal(e)
	}
	checkPlan(t, v.Script)
	for _, want := range []string{"storage: 25Gi", "tunnelbun-ai-gpu-check", "torch.cuda.mem_get_info", `subprocess.run(["vllm", "serve", "--help"]`, `name: USER, value: "vllm"`, `name: TORCHINDUCTOR_CACHE_DIR, value: "/tmp/torchinductor"`, "insecure-skip-tls-verify", "tunnelbun.io/ai-managed=true", "namespace: tb-apps-control", "resourceNames: [\"tunnelbun-ai-gpu-check\"", "tunnelbun-zdr-isolation", "memory.swap.max", "port-forward --address 127.0.0.1"} {
		if !strings.Contains(v.Script, want) {
			t.Fatal("missing", want)
		}
	}
	if strings.Contains(v.Script, "deployments/scale") {
		t.Fatal("ZDR grants scale permission")
	}
	v.Retention = "standard"
	if e := v.generate(core.Data{}); e != nil {
		t.Fatal(e)
	}
	checkPlan(t, v.Script)
	if !strings.Contains(v.Script, "deployments/scale") || strings.Contains(v.Script, "NodePort") {
		t.Fatal("standard role or exposure")
	}
	for _, s := range []string{v.Script} {
		if strings.Contains(s, "%!") {
			t.Fatal("format failure")
		}
	}
	a, b, c, d := aiLifecycle(v.Context, v.Name, v.ExpectedAPI)
	for _, s := range []string{a, b, c, d} {
		checkPlan(t, s)
		if !strings.Contains(s, "ai-managed") {
			t.Fatal("missing lifecycle scope")
		}
	}
}
func TestAIStatusDispatch(t *testing.T) {
	c := appConnector{AIWatches: map[string]aiWatch{"ai-test": {Namespace: "ai-test"}}, AIJob: &aiControlJob{ID: strings.Repeat("a", 43), Namespace: "ai-test", Action: "stop"}, AIJobTime: time.Now()}
	p := appPoll{Healthy: true, AIStatus: []aiStatus{{Namespace: "ai-test", Phase: "ready", Mode: "zdr"}, {Namespace: "not-tracked", Phase: "ready", Mode: "standard"}}}
	if job := syncAIStatus(&c, p, true); job == nil || job.Action != "stop" {
		t.Fatal(job)
	}
	if job := syncAIStatus(&c, p, true); job != nil {
		t.Fatal("replayed operation")
	}
	if len(c.AIWatches) != 1 || !c.AIWatches["ai-test"].Fresh() {
		t.Fatal(c)
	}
	p.AIResult = &appResult{ID: c.AIJob.ID, Status: "applied"}
	syncAIStatus(&c, p, true)
	if c.AIJob != nil {
		t.Fatal("result not accepted")
	}
	c.AIJob = &aiControlJob{ID: strings.Repeat("b", 43), Namespace: "ai-test", Action: "resume"}
	c.AIJobTime = time.Now()
	c.AIDelivered = false
	if job := syncAIStatus(&c, p, true); job != nil || c.AIJob != nil {
		t.Fatal("ZDR resume dispatched")
	}
}

func TestPipkinPublicReleaseDiscovery(t *testing.T) {
	old := aiHTTP
	defer func() { aiHTTP = old }()
	calls := 0
	digest := "sha256:" + strings.Repeat("b", 64)
	aiHTTP = &http.Client{Transport: hubTestTransport(func(r *http.Request) (*http.Response, error) {
		h := make(http.Header)
		body := ""
		if r.URL.Host != "ghcr.io" || r.URL.Scheme != "https" {
			t.Fatal("unexpected registry", r.URL)
		}
		switch r.URL.Path {
		case "/token":
			if r.URL.Query().Get("scope") != "repository:jakekalstad/pipkin:pull" {
				t.Fatal(r.URL)
			}
			body = `{"token":"public-token"}`
		case "/v2/jakekalstad/pipkin/tags/list":
			calls++
			if r.Header.Get("Authorization") != "Bearer public-token" {
				t.Fatal("scope")
			}
			if r.URL.Query().Get("last") == "" {
				// Ignore server-provided pagination URLs entirely.
				h.Set("Link", `<https://untrusted.example/next>; rel="next"`)
				body = `{"name":"jakekalstad/pipkin","tags":["latest","v0.9.0","v0.10.0","v1.0.0-rc.1"]}`
			} else if r.URL.Query().Get("last") == "v1.0.0-rc.1" {
				body = `{"name":"jakekalstad/pipkin","tags":["v1.0.0","v1.1.0","v1.1.0","1.2.0","sha-abc"]}`
			} else {
				t.Fatal(r.URL)
			}
		case "/v2/jakekalstad/pipkin/manifests/latest":
			if r.Method != "HEAD" {
				t.Fatal(r.Method)
			}
			h.Set("Docker-Content-Digest", digest)
		default:
			t.Fatal(r.URL)
		}
		return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	ctx := context.Background()
	choices, err := discoverPipkin(ctx)
	if err != nil || calls != 2 || len(choices) != 4 || choices[0].Label() != "v1.1.0" || choices[1].Label() != "v1.0.0" || choices[2].Label() != "v0.10.0" {
		t.Fatal(choices, err, calls)
	}
	got, err := resolveAIImage(ctx, pipkinLatest)
	if err != nil || got != officialPipkin+"@"+digest {
		t.Fatal(got, err)
	}
	if validAIImageTag("ghcr.io/other/pipkin:latest") || officialPipkinRef(officialPipkin+":v1.0.0-rc.1") {
		t.Fatal("mutable foreign ref or prerelease admitted")
	}
	t.Setenv("TUNNELBUN_AI_PIPKIN_IMAGES", "ghcr.io/example/pipkin:v1")
	choices, notice := pipkinChoices(ctx, true)
	if notice != "" || len(choices) != 1 || choices[0].Ref != "ghcr.io/example/pipkin:v1" {
		t.Fatal(choices, notice)
	}
	t.Setenv("TUNNELBUN_AI_PIPKIN_IMAGES", "https://invalid.example")
	choices, notice = pipkinChoices(ctx, true)
	if len(choices) != 0 || notice == "" {
		t.Fatal("invalid administrator configuration bypassed", choices, notice)
	}
}

func TestPipkinLocalVersionChange(t *testing.T) {
	old := officialPipkin + "@sha256:" + strings.Repeat("a", 64)
	next := officialPipkin + "@sha256:" + strings.Repeat("b", 64)
	script := aiPipkinChange("kind-dev", "ai-example", "https://127.0.0.1:6443", old, next)
	checkPlan(t, script)
	for _, want := range []string{"tunnelbun\\.io/ai-retention", "= standard", "insecure-skip-tls-verify", "/metadata/resourceVersion", "/spec/replicas", "/spec/template/spec/containers/0/image", "test \"$answer\" = yes", "patch deployment tunnelbun-pipkin", old, next} {
		if !strings.Contains(script, want) {
			t.Fatal("missing", want)
		}
	}
	if aiPipkinChange("kind-dev", "ai-example", "https://127.0.0.1:6443", old, pipkinLatest) != "" || validAIStatus(aiStatus{Namespace: "ai-example", Mode: "standard", Phase: "ready", PipkinImage: "ghcr.io/private/app@sha256:" + strings.Repeat("a", 64)}) {
		t.Fatal("unreviewed or private digest accepted")
	}
}

func TestPipkinVersionChangeExecution(t *testing.T) {
	dir := t.TempDir()
	fake := `#!/bin/sh
case "$*" in
 *"config view"*) printf '%s' '{"clusters":[{"cluster":{"server":"https://127.0.0.1:6443"}}]}' ;;
 *"get namespace"*"ai-managed"*) printf true ;;
 *"get namespace"*"ai-retention"*) printf '%s' "$TEST_MODE" ;;
 *"get deployment tunnelbun-pipkin"*) printf '{"metadata":{"resourceVersion":"42"},"spec":{"replicas":1,"template":{"spec":{"containers":[{"name":"pipkin","image":"%s"}]}}}}' "$TEST_IMAGE" ;;
 *"patch deployment tunnelbun-pipkin"*) printf '%s' "$*" > "$TEST_PATCH" ;;
 *"rollout status"*) : ;;
 *) exit 1 ;;
esac
`
	if e := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(fake), 0700); e != nil {
		t.Fatal(e)
	}
	old := officialPipkin + "@sha256:" + strings.Repeat("a", 64)
	next := officialPipkin + "@sha256:" + strings.Repeat("b", 64)
	script := aiPipkinChange("kind-dev", "ai-example", "https://127.0.0.1:6443", old, next)
	for _, test := range []struct {
		mode, image, answer string
		success             bool
	}{
		{"standard", old, "yes", true},
		{"zdr", old, "yes", false},
		{"standard", next, "yes", false},
		{"standard", old, "no", false},
	} {
		patch := filepath.Join(dir, "patch")
		_ = os.Remove(patch)
		cmd := exec.Command("bash", "-c", script)
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "TEST_MODE="+test.mode, "TEST_IMAGE="+test.image, "TEST_PATCH="+patch)
		cmd.Stdin = strings.NewReader(test.answer + "\n")
		output, e := cmd.CombinedOutput()
		if (e == nil) != test.success {
			t.Fatal(test, string(output), e)
		}
		b, e := os.ReadFile(patch)
		if test.success {
			if e != nil || !strings.Contains(string(b), next) || !strings.Contains(string(b), old) || !strings.Contains(string(b), "resourceVersion") {
				t.Fatal(string(b), e)
			}
		} else if !os.IsNotExist(e) {
			t.Fatal("unexpected mutation", test, string(b))
		}
	}
}

func TestPreferredAIConnector(t *testing.T) {
	clusters := []guidedCluster{
		{ID: "local", Target: "cluster-local"},
		{ID: "mesh", Target: "cluster", Network: "home"},
	}
	for _, tc := range []struct{ network, target, want string }{
		{"", "", ""}, {"home", "", "mesh"}, {"other", "", ""},
		{"", "cluster-local", "local"}, {"home", "cluster-local", ""},
	} {
		if got := preferredAIConnector(clusters, tc.network, tc.target); got != tc.want {
			t.Fatalf("network=%s target=%s got %s want %s", tc.network, tc.target, got, tc.want)
		}
	}
	if got := preferredAIConnector(clusters[:1], "", ""); got != "local" {
		t.Fatal("unique local cluster not selected", got)
	}
}

func TestRestoreAIWatchesRequiresFreshObservation(t *testing.T) {
	c := appConnector{}
	restoreAIWatches(&c, []string{"ai-test"})
	if c.AIWatches["ai-test"].Fresh() {
		t.Fatal("restored observation marked fresh")
	}
	syncAIStatus(&c, appPoll{Healthy: true, AIStatus: []aiStatus{{Namespace: "ai-test", Phase: "ready"}}}, true)
	restoreAIWatches(&c, []string{"ai-test"})
	if !c.AIWatches["ai-test"].Fresh() {
		t.Fatal("fresh observation lost")
	}
	restoreAIWatches(&c, nil)
	if len(c.AIWatches) != 0 {
		t.Fatal("forgotten workspace retained")
	}
}
