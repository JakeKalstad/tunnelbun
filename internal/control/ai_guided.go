package control

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"tunnelbun/internal/core"
)

type guidedCluster struct {
	ID, Label, Context, Target, Network, Endpoint, Namespace string
	GPU                                                      gpuInventory
}
type offlineAIWorkspace struct{ Connector, Label, Namespace string }
type savedAIPlanView struct{ Namespace, Model, URL string }

type guidedAIView struct {
	OfflineWorkspaces []offlineAIWorkspace
	SavedPlans        []savedAIPlanView
	aiView
	GPU                                                                                               gpuInventory
	Clusters                                                                                          []guidedCluster
	NetworkHint, NetworkHintLabel                                                                     string
	Connector, Search, SearchError, FormError                                                         string
	Results                                                                                           []aiModel
	ResolvedModel                                                                                     aiModel
	VLLMChoices, PipkinChoices                                                                        []aiImageChoice
	VLLMRef, PipkinRef, Storage, LifecycleNS, PipkinNotice                                            string
	Review, Lifecycle, Resolved, ManageOnly, PipkinConfigured                                         bool
	StatusCommand, StopCommand, ResumeCommand, OpenCommand                                            string
	Watches                                                                                           []aiWatch
	AILastResult                                                                                      string
	AIBusy                                                                                            bool
	UpdateCheck                                                                                       bool
	UpdateChoices                                                                                     []aiImageChoice
	CurrentPipkin, UpdateRef, UpdateDigest, UpdateNotice, UpdateCommand, RollbackCommand, CurrentMode string
}

func (s *Server) guidedClusters(d core.Data) []guidedCluster {
	// Reuse the existing live connector inventory; never grant it node or namespace authority.
	s.apps.mu.Lock()
	defer s.apps.mu.Unlock()
	out := []guidedCluster{}
	for id, c := range s.apps.connectors {
		h, ok := d.ExecutionHosts[id]
		c = s.apps.expire(c, time.Now())
		if !ok || h.Revoked || !c.Fresh || !c.Healthy || !contextName.MatchString(c.Diagnostic.Context) {
			continue
		}
		endpoint, e := url.Parse(c.Diagnostic.Endpoint)
		if e != nil || endpoint.Scheme != "https" {
			continue
		}
		ip, e := netip.ParseAddr(endpoint.Hostname())
		if e != nil || !ip.Is4() {
			continue
		}
		g := guidedCluster{ID: id, Label: strings.TrimPrefix(h.Name, "kube-") + " · " + c.Cluster, Context: c.Diagnostic.Context, Endpoint: c.Diagnostic.Endpoint, Namespace: c.Namespace, GPU: c.GPUInventory}
		if ip.IsLoopback() {
			g.Target = "cluster-local"
		} else {
			for _, n := range d.Networks {
				p, e := netip.ParsePrefix(n.Prefix)
				if e == nil && p.Contains(ip) {
					g.Target = "cluster"
					g.Network = n.ID
					break
				}
			}
		}
		if g.Target != "" {
			out = append(out, g)
		}
	}
	// Stable order for repeat visits.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && (out[j].Label < out[j-1].Label || (out[j].Label == out[j-1].Label && out[j].ID < out[j-1].ID)); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// A network hint chooses a unique matching mesh API, never silently chooses
// an unrelated local/mesh cluster. An explicit connector selection wins.
func preferredAIConnector(clusters []guidedCluster, network, target string) string {
	var id string
	for _, c := range clusters {
		if network != "" && c.Network != network {
			continue
		}
		if target == "cluster-local" && c.Target != "cluster-local" {
			continue
		}
		if target == "cluster" && c.Target != "cluster" {
			continue
		}
		if id != "" {
			return ""
		}
		id = c.ID
	}
	return id
}

func (v guidedAIView) NativeURL() string {
	q := url.Values{"legacy": {"1"}, "target": {"network"}}
	if v.NetworkHint != "" {
		q.Set("network", v.NetworkHint)
	} else if v.Network != "" {
		q.Set("network", v.Network)
	}
	return "/quickstart-ai?" + q.Encode()
}

func (v guidedAIView) ConnectionURL() string {
	return aiConnectionURL("/applications", v.NavigationDraft(), v.Connector, "")
}

// Confirmation is an authenticated, CSRF-protected mutation. GET previews
// remain read-only, including when an old confirmation URL is revisited.
func (s *Server) aiConfirm(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.post(w, r); !ok {
		return
	}
	q := aiDraft(r.PostForm.Encode())
	for _, k := range []string{"connector", "image_override", "pipkin_override", "reviewed"} {
		q.Set(k, r.PostForm.Get(k))
	}
	q.Set("preview", "1")
	q.Set("confirm", "1")
	r.URL.RawQuery = q.Encode()
	s.guidedAI(w, r)
}

func (s *Server) guidedAI(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	d := s.store.Snapshot()
	v := guidedAIView{aiView: aiView{Layout: s.layout(r, "Deploy private AI", "ai-quickstart"), Target: q.Get("target"), Name: q.Get("name"), Model: normalizeAIModel(q.Get("model")), Revision: q.Get("revision"), Memory: q.Get("memory"), ContextLength: q.Get("length"), Retention: q.Get("retention"), PVC: q.Get("pvc"), ZDR: s.settings.ZeroDataRetention, Provision: true}, Connector: q.Get("connector"), Search: strings.TrimSpace(q.Get("search")), VLLMRef: q.Get("vllm_ref"), PipkinRef: q.Get("pipkin_ref"), Storage: q.Get("storage"), LifecycleNS: q.Get("manage"), Review: q.Get("reviewed") == "1"}
	v.ManageOnly = q.Get("mode") == "manage" || v.LifecycleNS != ""
	v.PipkinConfigured = os.Getenv("TUNNELBUN_AI_PIPKIN_IMAGES") != ""
	v.Clusters = s.guidedClusters(d)
	if v.ManageOnly {
		ready := map[string]bool{}
		for _, c := range v.Clusters {
			ready[c.ID] = true
		}
		for id, h := range d.ExecutionHosts {
			if h.Revoked || ready[id] || !strings.HasPrefix(h.Name, "kube-") {
				continue
			}
			for _, ns := range h.AIWorkspaces {
				v.OfflineWorkspaces = append(v.OfflineWorkspaces, offlineAIWorkspace{id, strings.TrimPrefix(h.Name, "kube-"), ns})
			}
		}
		sort.Slice(v.OfflineWorkspaces, func(i, j int) bool {
			a, b := v.OfflineWorkspaces[i], v.OfflineWorkspaces[j]
			if a.Label != b.Label {
				return a.Label < b.Label
			}
			if a.Connector != b.Connector {
				return a.Connector < b.Connector
			}
			return a.Namespace < b.Namespace
		})
	}
	v.NetworkHint = q.Get("network")
	if v.NetworkHint != "" {
		for _, n := range d.Networks {
			if n.ID == v.NetworkHint {
				v.NetworkHintLabel = n.Name
				break
			}
		}
		if v.NetworkHintLabel == "" {
			fail(w, 404)
			return
		}
	}
	if v.Connector == "" {
		v.Connector = preferredAIConnector(v.Clusters, v.NetworkHint, q.Get("target"))
		if !v.ManageOnly {
			if recommended := preferredGPUConnector(v.Clusters, v.NetworkHint, q.Get("target")); recommended != "" {
				v.Connector = recommended
			}
		}
	}
	for _, c := range v.Clusters {
		if c.ID == v.Connector {
			v.Context, v.Target, v.Network, v.ExpectedAPI, v.ConnectorNS = c.Context, c.Target, c.Network, c.Endpoint, c.Namespace
			v.GPU = c.GPU
			break
		}
	}
	// Only offer review against the original fresh connector binding. This
	// restores preferences, not execution authority or live readiness.
	if v.Context != "" {
		h := d.ExecutionHosts[v.Connector]
		binding := core.Hash(v.Context + "\x00" + v.ExpectedAPI + "\x00" + v.ConnectorNS)
		for _, p := range h.AIPlans {
			if !p.Valid() || p.Binding != binding || (v.ZDR && p.Retention != "zdr") {
				continue
			}
			q := url.Values{"guided": {"1"}, "connector": {v.Connector}, "name": {p.Namespace}, "model": {p.Model}, "revision": {p.Revision}, "retention": {p.Retention}, "vllm_ref": {p.VLLM}, "pipkin_ref": {p.Pipkin}, "pvc": {p.PVC}, "memory": {strconv.Itoa(p.MemoryMiB)}, "length": {strconv.Itoa(p.ContextTokens)}, "storage": {strconv.Itoa(p.StorageGiB)}}
			v.SavedPlans = append(v.SavedPlans, savedAIPlanView{p.Namespace, p.Model, "/quickstart-ai?" + q.Encode() + "#configure"})
		}
		sort.Slice(v.SavedPlans, func(i, j int) bool { return v.SavedPlans[i].Namespace < v.SavedPlans[j].Namespace })
	}
	if v.Name == "" {
		v.Name = "ai-" + strconv.FormatInt(time.Now().Unix(), 36)
	}
	if v.Model == "" {
		v.Model = "Qwen/Qwen3-0.6B"
	}
	if v.PVC == "" {
		v.PVC = "models"
	}
	if v.Retention == "" || v.ZDR {
		v.Retention = "zdr"
	}
	v.VLLMChoices = aiImages("TUNNELBUN_AI_VLLM_IMAGES")
	v.PipkinChoices = aiImages("TUNNELBUN_AI_PIPKIN_IMAGES")
	// Confirmation must not depend on mutable release discovery, and status
	// polling must not contact external registries.
	if v.Context != "" && !v.ManageOnly && q.Get("preview") != "1" {
		if v.PipkinConfigured || s.allowRateRequest("ai-releases:"+v.User, 30) {
			v.PipkinChoices, v.PipkinNotice = pipkinChoices(r.Context(), q.Get("refresh_releases") == "1")
		} else {
			v.PipkinChoices = []aiImageChoice{{pipkinLatest}}
			v.PipkinNotice = "Release lookup rate limit reached. Retry shortly or resolve the official latest image on review."
		}
	}

	if len(v.VLLMChoices) == 0 {
		v.VLLMChoices = []aiImageChoice{{"vllm/vllm-openai:v0.14.0"}}
	}
	if q.Get("image_override") != "" {
		v.VLLMRef = q.Get("image_override")
	}
	if q.Get("pipkin_override") != "" {
		v.PipkinRef = q.Get("pipkin_override")
	}
	if v.VLLMRef == "" {
		v.VLLMRef = v.VLLMChoices[0].Ref
	}
	if v.PipkinRef == "" && len(v.PipkinChoices) > 0 {
		v.PipkinRef = v.PipkinChoices[0].Ref
	}
	if v.PipkinRef == "" && !v.PipkinConfigured && q.Get("preview") == "1" {
		v.PipkinRef = pipkinLatest
	}
	if !v.PipkinConfigured && officialPipkinRef(v.PipkinRef) && !aiChoiceAllowed(v.PipkinRef, v.PipkinChoices) {
		v.PipkinChoices = append(v.PipkinChoices, aiImageChoice{v.PipkinRef})
	}
	if v.Context != "" && !v.ManageOnly && v.Search != "" && q.Get("preview") != "1" {
		if !s.allowRateRequest("ai-catalogue:"+v.User, 15) {
			v.SearchError = "Too many requests; try again shortly."
		} else {
			var e error
			v.Results, e = searchAIModels(r.Context(), v.Search)
			if e != nil {
				v.SearchError = e.Error()
			}
		}
	}
	if v.Context != "" && v.LifecycleNS != "" {
		if labelName.MatchString(v.LifecycleNS) {
			v.Lifecycle = true
			v.StatusCommand, v.StopCommand, v.ResumeCommand, v.OpenCommand = aiLifecycle(v.Context, v.LifecycleNS, v.ExpectedAPI)
		} else {
			v.FormError = "Enter the dedicated AI namespace from deployment."
		}
	}
	if v.Context != "" {
		s.apps.mu.Lock()
		c := s.apps.connectors[v.Connector]
		for _, n := range watchNames(c) {
			v.Watches = append(v.Watches, c.AIWatches[n])
		}
		v.AILastResult = c.AILastResult
		v.AIBusy = c.AIJob != nil && time.Since(c.AIJobTime) < appJobTTL
		s.apps.mu.Unlock()
	}
	if v.ManageOnly && v.Lifecycle && q.Get("versions") == "1" {
		v.UpdateCheck = true
		for _, watch := range v.Watches {
			if watch.Namespace == v.LifecycleNS && watch.Fresh() && watch.Status.Phase == "ready" {
				v.CurrentPipkin, v.CurrentMode = watch.Status.PipkinImage, watch.Status.Mode
			}
		}
		if v.CurrentPipkin == "" {
			v.UpdateCheck = false
		} else if !s.allowRateRequest("ai-update:"+v.User, 15) {
			v.UpdateNotice = "Too many release checks; retry shortly."
		} else {
			v.UpdateChoices, v.UpdateNotice = pipkinChoices(r.Context(), q.Get("refresh_releases") == "1")
			v.UpdateRef = q.Get("update_ref")
			if v.UpdateRef == "" && len(v.UpdateChoices) > 0 {
				v.UpdateRef = v.UpdateChoices[0].Ref
			}
			if aiChoiceAllowed(v.UpdateRef, v.UpdateChoices) {
				image, e := resolveAIImage(r.Context(), v.UpdateRef)
				if e != nil {
					v.UpdateNotice = "Could not resolve the selected release: " + e.Error()
				} else if !officialPipkinDigest(image) {
					v.UpdateNotice = "Release changes through this screen are limited to the official Pipkin image."
				} else {
					v.UpdateDigest = image
					if image == v.CurrentPipkin {
						v.UpdateNotice = "This workspace already uses the selected release digest."
					} else if v.CurrentMode == "zdr" || v.ZDR {
						v.UpdateNotice = "The selected digest differs. Deploy a fresh ZDR session with the desired version; never replace a running strict session."
					} else if v.AIBusy {
						v.UpdateNotice = "Wait for the pending lifecycle operation to finish before changing releases."
					} else {
						v.UpdateNotice = "The selected release differs from the running image. Review the digest before changing it."
						v.UpdateCommand = aiPipkinChange(v.Context, v.LifecycleNS, v.ExpectedAPI, v.CurrentPipkin, image)
						v.RollbackCommand = aiPipkinChange(v.Context, v.LifecycleNS, v.ExpectedAPI, image, v.CurrentPipkin)
					}
				}
			}
		}
	}
	status := 200
	if q.Get("preview") == "1" {
		e := func() error {
			if v.Context == "" {
				return fmt.Errorf("Select a connected cluster with a verified local or mesh API")
			}
			if v.GPU.Blocked() {
				return fmt.Errorf("No ready NVIDIA GPU resources in this cluster. Complete GPU setup or select another cluster.")
			}
			if !s.allowRateRequest("ai-resolve:"+v.User, 15) {
				return fmt.Errorf("Too many requests; try again shortly")
			}
			if !aiChoiceAllowed(v.VLLMRef, v.VLLMChoices) && !imageDigest.MatchString(v.VLLMRef) {
				return fmt.Errorf("Select a configured vLLM release or enter a reviewed immutable digest")
			}
			if !aiChoiceAllowed(v.PipkinRef, v.PipkinChoices) && !imageDigest.MatchString(v.PipkinRef) {
				return fmt.Errorf("Choose a published Pipkin release or enter a reviewed immutable digest in advanced settings")
			}
			if q.Get("confirm") == "1" && (!v.Review || !imageDigest.MatchString(v.VLLMRef) || !imageDigest.MatchString(v.PipkinRef) || !hfRevision.MatchString(v.Revision)) {
				return fmt.Errorf("Review and confirm the resolved immutable inputs first")
			}
			m, e := resolveAIModel(r.Context(), v.Model, v.Revision)
			if e != nil {
				return e
			}
			v.ResolvedModel = m
			v.Model = m.ID
			v.Revision = m.SHA
			ram, length, storage, vram := aiSizing(m)
			if v.Memory == "" {
				v.Memory = strconv.Itoa(ram)
			}
			if v.ContextLength == "" {
				v.ContextLength = strconv.Itoa(length)
			}
			if v.Storage == "" {
				v.Storage = strconv.Itoa(storage)
			}
			v.StorageGiB, e = aiParseStorage(v.Storage)
			if e != nil {
				return e
			}
			if bytes, _ := m.weights(); bytes > int64(v.StorageGiB)*(1<<30) {
				return fmt.Errorf("Model weights exceed requested storage")
			}
			v.MinVRAM = vram
			v.Image, e = resolveAIImage(r.Context(), v.VLLMRef)
			if e != nil {
				return fmt.Errorf("vLLM: %w", e)
			}
			v.PipkinImage, e = resolveAIImage(r.Context(), v.PipkinRef)
			if e != nil {
				return fmt.Errorf("Pipkin: %w", e)
			}
			return v.generate(d)
		}()
		if e != nil {
			v.FormError = e.Error()
			status = 400
		} else {
			v.Resolved = true
			v.Plan = q.Get("confirm") == "1"
			if v.Plan && r.Method == http.MethodPost {
				memory, _ := strconv.Atoi(v.Memory)
				length, _ := strconv.Atoi(v.ContextLength)
				plan := core.AIPlan{Namespace: v.Name, Model: v.Model, Revision: v.Revision, VLLM: v.Image, Pipkin: v.PipkinImage, PVC: v.PVC, Retention: v.Retention, Binding: core.Hash(v.Context + "\x00" + v.ExpectedAPI + "\x00" + v.ConnectorNS), MemoryMiB: memory, ContextTokens: length, StorageGiB: v.StorageGiB}
				if e := s.trackAIWorkspace(v.Connector, v.Name, v.User, plan); e != nil {
					v.Plan = false
					v.FormError = e.Error()
					status = 409
				} else {
					s.apps.mu.Lock()
					c := s.apps.connectors[v.Connector]
					v.Watches = nil
					for _, n := range watchNames(c) {
						v.Watches = append(v.Watches, c.AIWatches[n])
					}
					s.apps.mu.Unlock()
				}
			}
			v.Lifecycle = v.Plan
			v.LifecycleNS = v.Name
			v.ManageOnly = false
			v.StatusCommand, v.StopCommand, v.ResumeCommand, v.OpenCommand = aiLifecycle(v.Context, v.Name, v.ExpectedAPI)
		}
	}
	// Resolve the saved local connector identity before any generated command runs.
	for _, command := range []*string{&v.Script, &v.StatusCommand, &v.StopCommand, &v.ResumeCommand, &v.OpenCommand, &v.UpdateCommand, &v.RollbackCommand} {
		if *command != "" && v.Connector != "" {
			*command = aiBindLocalConfig(*command, v.Connector, v.Context, v.ExpectedAPI)
		}
	}
	for i := range v.Watches {
		watch := &v.Watches[i]
		watch.RemovalCommand = (appConnector{ID: v.Connector, Diagnostic: appDiagnostic{Context: v.Context, Endpoint: v.ExpectedAPI}}).WorkspaceRemoval(watch.Namespace)
		p, ok := d.ExecutionHosts[v.Connector].AIPlans[watch.Namespace]
		if !ok || !aiRecoveryEligible(*watch, p, v.AIBusy) {
			continue
		}
		if command, err := aiRecoverGPU(v.aiView, d, p); err == nil {
			watch.RecoveryCommand = aiBindLocalConfig(command, v.Connector, v.Context, v.ExpectedAPI)
		}
	}
	renderHTML(w, "ai-guided.html", v, status)
}

// Only explicitly marked namespaces created by the guided launcher can be managed.
// The local operator's kubeconfig is required; no controller-side cluster admin access.
func aiLifecycle(context, namespace, endpoint string) (status, stop, resume, open string) {
	pre := fmt.Sprintf("(\nset -eu\nctx=%s\nns=%s\n", sh(context), sh(namespace)) + aiEndpointCheck(endpoint) +
		`test "$(kubectl --context "$ctx" get namespace "$ns" -o jsonpath='{.metadata.labels.tunnelbun\.io/ai-managed}')" = true || { echo 'Not a guided AI namespace' >&2; exit 1; }
mode=$(kubectl --context "$ctx" get namespace "$ns" -o jsonpath='{.metadata.labels.tunnelbun\.io/ai-retention}')
test "$mode" = zdr || test "$mode" = standard
`
	status = pre + `kubectl --context "$ctx" -n "$ns" get jobs,pods,deployments,pvc
kubectl --context "$ctx" -n "$ns" get events --field-selector type=Warning
)`
	stop = pre + `# Persist cancellation before removing any resources.
kubectl --context "$ctx" annotate namespace "$ns" tunnelbun.io/ai-cancelled=true --overwrite
kubectl --context "$ctx" -n "$ns" delete job tunnelbun-model-stage tunnelbun-ai-gpu-check tunnelbun-ai-gpu-recheck --ignore-not-found --cascade=foreground --wait=true --timeout=90s
if [ "$mode" = zdr ]; then
  kubectl --context "$ctx" -n "$ns" delete job tunnelbun-zdr-session --ignore-not-found --wait=true --timeout=90s
else
  for deploy in tunnelbun-pipkin tunnelbun-model; do
    if [ -n "$(kubectl --context "$ctx" -n "$ns" get deployment "$deploy" --ignore-not-found -o name)" ]; then
      kubectl --context "$ctx" -n "$ns" scale deployment/"$deploy" --replicas=0
    fi
  done
fi
echo 'Stopped; model PVC and isolation policies retained.'
)`
	resume = pre + `test "$mode" = standard || { echo 'ZDR sessions are temporary: create a new session in the wizard.'; exit 1; }
kubectl --context "$ctx" -n "$ns" scale deployment/tunnelbun-model deployment/tunnelbun-pipkin --replicas=1
kubectl --context "$ctx" -n "$ns" rollout status deployment/tunnelbun-model --timeout=15m
kubectl --context "$ctx" -n "$ns" rollout status deployment/tunnelbun-pipkin --timeout=5m
)`
	open = pre + `test "$mode" = standard || { echo 'Use the original ZDR session terminal; never reconnect outside its cleanup guard.'; exit 1; }
kubectl --context "$ctx" -n "$ns" port-forward --address 127.0.0.1 deployment/tunnelbun-pipkin 8787:8787
)`
	return
}

// A real scheduled GPU probe verifies the NVIDIA device plugin, CUDA runtime and
// estimated VRAM floor before downloading model weights. It handles no user data.
func aiGPUPreflight(v aiView) string {
	return fmt.Sprintf(`echo "[2/5] Checking GPU runtime and available VRAM"
kubectl --context "$ctx" -n "$ns" create -f - <<'AI_GPU_CHECK'
apiVersion: batch/v1
kind: Job
metadata: {name: tunnelbun-ai-gpu-check}
spec:
  backoffLimit: 0
  activeDeadlineSeconds: 300
  template:
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        runAsGroup: 1000
        seccompProfile: {type: RuntimeDefault}
      containers:
      - name: gpu
        image: %s
        command: ["python3", "-c"]
        args:
        - |
          import subprocess
          import torch
          subprocess.run(["vllm", "serve", "--help"], check=True, timeout=120, stdout=subprocess.DEVNULL)
          assert torch.cuda.is_available(), "CUDA unavailable; check NVIDIA device plugin and drivers"
          free, total = torch.cuda.mem_get_info()
          print("GPU:", torch.cuda.get_device_name(0), "VRAM MiB:", total // (1024 * 1024), "free MiB:", free // (1024 * 1024))
          assert free >= %d * 1024**3, "Estimated weights and runtime exceed free GPU memory; choose a smaller or quantized model"
        env:
`+aiInferenceEnv+`        - {name: HF_HUB_OFFLINE, value: "1"}
        - {name: VLLM_NO_USAGE_STATS, value: "1"}
        securityContext:
          allowPrivilegeEscalation: false
          capabilities: {drop: ["ALL"]}
        resources:
          limits: {nvidia.com/gpu: 1, memory: "%sMi"}
AI_GPU_CHECK
if ! launch_allowed; then
  kubectl --context "$ctx" -n "$ns" delete job tunnelbun-ai-gpu-check --cascade=foreground --wait=true --timeout=90s
  exit 1
fi
if ! wait_ai_job tunnelbun-ai-gpu-check 330; then
  kubectl --context "$ctx" -n "$ns" logs job/tunnelbun-ai-gpu-check --tail=20 || true
  echo 'GPU verification did not reach a confirmed successful state. Check the workspace status; a completed Job can be resumed.' >&2
  exit 1
fi
# Job completion, not log availability, is the authoritative check.
kubectl --context "$ctx" -n "$ns" logs job/tunnelbun-ai-gpu-check --tail=10 || true
echo 'GPU verification passed. Continuing to model staging.'
`, v.Image, v.MinVRAM, v.Memory)
}

// Check the exact reported endpoint and reject insecure kubeconfigs before any
// mutation. This also guards lifecycle commands against context switching.
func aiEndpointCheck(endpoint string) string {
	return fmt.Sprintf(`kubectl --context "$ctx" config view --minify -o json | python3 -c 'import json,sys; c=json.load(sys.stdin)["clusters"][0]["cluster"]; assert c["server"].rstrip("/")==sys.argv[1].rstrip("/") and not c.get("insecure-skip-tls-verify",False), "Kubeconfig endpoint changed or TLS verification disabled"' %s
`, sh(endpoint))
}

func (v guidedAIView) VLLMOverride() string {
	if imageDigest.MatchString(v.VLLMRef) && !aiChoiceAllowed(v.VLLMRef, v.VLLMChoices) {
		return v.VLLMRef
	}
	return ""
}
func (v guidedAIView) PipkinOverride() string {
	if imageDigest.MatchString(v.PipkinRef) && !aiChoiceAllowed(v.PipkinRef, v.PipkinChoices) {
		return v.PipkinRef
	}
	return ""
}

func aiStatusRole(v aiView) string {
	scale := ""
	if v.Retention == "standard" {
		scale = `- apiGroups: ["apps"]
  resources: ["deployments/scale"]
  resourceNames: ["tunnelbun-model", "tunnelbun-pipkin"]
  verbs: ["get", "patch"]
`
	}
	return fmt.Sprintf(`# Restricted, optional application connector lifecycle access: no namespace, pod, log, Secret or PVC mutation.
kubectl --context "$ctx" -n "$ns" create -f - <<'AI_STATUS_ROLE'
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: tunnelbun-ai-status}
rules:
- apiGroups: ["batch"]
  resources: ["jobs"]
  resourceNames: ["tunnelbun-ai-gpu-check", "tunnelbun-ai-gpu-recheck", "tunnelbun-model-stage", "tunnelbun-zdr-session"]
  verbs: ["get", "delete"]
- apiGroups: ["apps"]
  resources: ["deployments"]
  resourceNames: ["tunnelbun-model", "tunnelbun-pipkin"]
  verbs: ["get"]
%s---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: tunnelbun-ai-status}
subjects:
- kind: ServiceAccount
  name: connector
  namespace: %s-control
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: tunnelbun-ai-status
AI_STATUS_ROLE
`, scale, v.ConnectorNS)
}

func (v guidedAIView) ReleaseURL() string {
	q := url.Values{"guided": {"1"}, "connector": {v.Connector}, "model": {v.Model}, "revision": {v.Revision}, "name": {v.Name}, "retention": {v.Retention}, "refresh_releases": {"1"}, "vllm_ref": {v.VLLMRef}, "memory": {v.Memory}, "length": {v.ContextLength}, "storage": {v.Storage}, "pvc": {v.PVC}}
	if v.PipkinRef != pipkinLatest {
		q.Set("pipkin_ref", v.PipkinRef)
	}
	if v.NetworkHint != "" {
		q.Set("network", v.NetworkHint)
	}
	return "/quickstart-ai?" + q.Encode() + "#configure"
}
func (v guidedAIView) ModelURL(model string) string {
	q := url.Values{"guided": {"1"}, "connector": {v.Connector}, "model": {model}, "name": {v.Name}, "retention": {v.Retention}, "vllm_ref": {v.VLLMRef}, "pipkin_ref": {v.PipkinRef}}
	if v.NetworkHint != "" {
		q.Set("network", v.NetworkHint)
	}
	return "/quickstart-ai?" + q.Encode() + "#configure"
}

// Editing after review returns to the selected version and resolved model
// revision. Changing the model via search clears model-specific estimates.
func (v guidedAIView) EditURL() string {
	q := url.Values{"guided": {"1"}, "connector": {v.Connector}, "model": {v.Model}, "revision": {v.Revision}, "name": {v.Name}, "retention": {v.Retention}, "vllm_ref": {v.VLLMRef}, "pipkin_ref": {v.PipkinRef}, "memory": {v.Memory}, "length": {v.ContextLength}, "storage": {v.Storage}, "pvc": {v.PVC}}
	if v.NetworkHint != "" {
		q.Set("network", v.NetworkHint)
	}
	return "/quickstart-ai?" + q.Encode() + "#configure"
}

// Local administrator-only standard update; no new connector mutation rights.
// Test the observed resource version, running replica count, container identity
// and previous digest in the same atomic Kubernetes JSON patch.
func aiPipkinChange(context, namespace, endpoint, from, to string) string {
	if !contextName.MatchString(context) || !labelName.MatchString(namespace) || !officialPipkinDigest(from) || !officialPipkinDigest(to) || from == to {
		return ""
	}
	return fmt.Sprintf("(\nset -eu\nctx=%s\nns=%s\nold=%s\nnew=%s\n", sh(context), sh(namespace), sh(from), sh(to)) + aiEndpointCheck(endpoint) + `test "$(kubectl --context "$ctx" get namespace "$ns" -o jsonpath='{.metadata.labels.tunnelbun\.io/ai-managed}')" = true
test "$(kubectl --context "$ctx" get namespace "$ns" -o jsonpath='{.metadata.labels.tunnelbun\.io/ai-retention}')" = standard
printf 'Changing Pipkin from %s to %s replaces its pod. Legacy emptyDir workspaces may lose data; review the release and export important files first. Type yes to continue: ' "$old" "$new"
IFS= read -r answer
test "$answer" = yes
patch=$(kubectl --context "$ctx" -n "$ns" get deployment tunnelbun-pipkin -o json | python3 -c '
import json, sys
d=json.load(sys.stdin)
containers=d["spec"]["template"]["spec"]["containers"]
assert len(containers)==1 and containers[0]["name"]=="pipkin"
assert containers[0]["image"]==sys.argv[1] and d["spec"]["replicas"]==1, "Workspace changed; refresh and review again"
print(json.dumps([
 {"op":"test","path":"/metadata/resourceVersion","value":d["metadata"]["resourceVersion"]},
 {"op":"test","path":"/spec/replicas","value":1},
 {"op":"test","path":"/spec/template/spec/containers/0/name","value":"pipkin"},
 {"op":"test","path":"/spec/template/spec/containers/0/image","value":sys.argv[1]},
 {"op":"replace","path":"/spec/template/spec/containers/0/image","value":sys.argv[2]}
]))
' "$old" "$new")
kubectl --context "$ctx" -n "$ns" patch deployment tunnelbun-pipkin --type=json -p "$patch"
kubectl --context "$ctx" -n "$ns" rollout status deployment/tunnelbun-pipkin --timeout=5m
echo 'Release switched. Reopen the private port-forward and check application health.'
)`
}

// The resolver runs locally, never sends administrator credentials to the controller.
func aiBindLocalConfig(command, connector, context, endpoint string) string {
	prefix := fmt.Sprintf("KUBECONFIG=$(python3 deploy/ai-kubeconfig.py %s %s %s) || exit 1\nexport KUBECONFIG\n", sh(connector), sh(context), sh(endpoint))
	return strings.Replace(command, "set -eu\n", "set -eu\n"+prefix, 1)
}
