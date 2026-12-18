package control

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"tunnelbun/internal/core"
)

var (
	hfRepo      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}/[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$`)
	hfRevision  = regexp.MustCompile(`^[a-fA-F0-9]{40}$`)
	gpuUUID     = regexp.MustCompile(`^GPU-[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$`)
	imageDigest = regexp.MustCompile(`^[a-z0-9][a-z0-9./:_-]{0,200}@sha256:[a-f0-9]{64}$`)
	labelName   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}[a-z0-9]$|^[a-z]$`)
	contextName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}$`)
)

type aiView struct {
	Layout
	Networks                                                                                                                             []core.Network
	Nodes                                                                                                                                []core.Node
	Network, Target, Model, Revision, Name, GPU, Memory, ContextLength, Retention, ModelDevice, Client, Image, PipkinImage, Context, PVC string
	Ready, Plan, ZDR                                                                                                                     bool
	Script, PipkinConfig, ClientURL, PipkinScript, PipkinRevision, VLLMVersion, IPC                                                      string
}

func (s *Server) aiQuickstart(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.auth(r); !ok {
		fail(w, 403)
		return
	}
	q := r.URL.Query()
	v := aiView{Layout: s.layout(r, "AI quick start", "ai-quickstart"), Network: q.Get("network"), Target: q.Get("target"), Model: q.Get("model"), Revision: q.Get("revision"), Name: q.Get("name"), GPU: q.Get("gpu"), Memory: q.Get("memory"), ContextLength: q.Get("length"), Retention: q.Get("retention"), ModelDevice: q.Get("model_device"), Client: q.Get("client"), Image: q.Get("image"), PipkinImage: q.Get("pipkin_image"), PipkinRevision: q.Get("pipkin_revision"), VLLMVersion: q.Get("vllm_version"), IPC: q.Get("ipc"), Context: q.Get("context"), PVC: q.Get("pvc"), ZDR: s.settings.ZeroDataRetention}
	if v.Target == "" {
		v.Target = "network"
	}
	if v.IPC == "" {
		v.IPC = "strict"
	}
	if v.Name == "" {
		v.Name = "private-model"
	}
	if v.Memory == "" {
		v.Memory = "8192"
	}
	if v.ContextLength == "" {
		v.ContextLength = "4096"
	}
	if v.Retention == "" {
		v.Retention = "zdr"
	}
	d := s.store.Snapshot()
	v.Networks = d.Networks
	for _, n := range d.Networks {
		if n.ID == v.Network {
			v.Ready = s.readiness(d, n).Ready
		}
	}
	if v.Network != "" && !s.networkExists(v.Network) {
		fail(w, 404)
		return
	}
	for _, n := range d.Nodes {
		if n.Network == v.Network && !n.Revoked {
			v.Nodes = append(v.Nodes, n)
		}
	}
	status := 200
	if q.Get("preview") == "1" {
		if err := v.generate(d); err != nil {
			v.Error = err.Error()
			status = 400
		} else {
			v.Plan = true
		}
	}
	renderHTML(w, "ai-quickstart.html", v, status)
}
func (v *aiView) generate(d core.Data) error {
	v.Script, v.PipkinScript, v.PipkinConfig, v.ClientURL = "", "", "", ""
	if !core.ValidNetworkID(v.Network) || !labelName.MatchString(v.Name) || !hfRepo.MatchString(v.Model) || !hfRevision.MatchString(v.Revision) {
		return fmt.Errorf("Choose a network, workload name, Hugging Face repository and exact 40-character model commit")
	}
	memory, e := strconv.Atoi(v.Memory)
	length, e2 := strconv.Atoi(v.ContextLength)
	if e != nil || e2 != nil || memory < 2048 || memory > 1048576 || length < 256 || length > 262144 {
		return fmt.Errorf("Choose 2048–1048576 MiB of RAM and a context of 256–262144 tokens")
	}
	if v.Retention != "standard" && v.Retention != "zdr" {
		return fmt.Errorf("Choose a retention mode")
	}
	if v.ZDR && v.Retention != "zdr" {
		return fmt.Errorf("Controller ZDR is enabled; choose ZDR for this deployment")
	}
	if v.Target == "cluster" {
		if !imageDigest.MatchString(v.Image) || !imageDigest.MatchString(v.PipkinImage) || !contextName.MatchString(v.Context) || !labelName.MatchString(v.PVC) {
			return fmt.Errorf("Specify the exact kubectl context, pre-staged model PVC and digest-pinned vLLM and Pipkin images")
		}
		var prefix string
		for _, net := range d.Networks {
			if net.ID == v.Network {
				prefix = net.Prefix
			}
		}
		if prefix == "" || strings.HasPrefix(v.Name, "kube-") || v.Name == "default" {
			return fmt.Errorf("Choose a dedicated non-system namespace on the selected network")
		}
		if v.Retention == "zdr" {
			v.Script = clusterZDRPlan(*v, memory, length, prefix)
		} else {
			v.Script = clusterAIPlan(*v, memory, length, prefix)
		}
		v.ClientURL = "http://127.0.0.1:8787"
		return nil
	}
	if v.Target != "network" || !v.Ready {
		return fmt.Errorf("Choose a ready managed gateway network (or cluster target)")
	}
	if v.IPC == "" {
		v.IPC = "strict"
	}
	if v.IPC != "strict" && v.IPC != "private" {
		return fmt.Errorf("Choose strict or private IPC")
	}
	if !gpuUUID.MatchString(v.GPU) {
		return fmt.Errorf("Enter a physical NVIDIA GPU UUID from tunnelbunctl agent-vpn gpu-list")
	}
	model, ok := d.Nodes[v.ModelDevice]
	client, ok2 := d.Nodes[v.Client]
	if !ok || !ok2 || model.Network != v.Network || client.Network != v.Network || model.Revoked || client.Revoked || !model.Static || model.ID == client.ID || model.ID == d.Gateways[v.Network].NodeID || client.ID == d.Gateways[v.Network].NodeID {
		return fmt.Errorf("Choose a downloaded model VPN profile and a distinct client device on this network (not the gateway)")
	}
	for _, n := range []core.Node{model, client} {
		ip, e := netip.ParseAddr(n.IP)
		if e != nil || !ip.Is4() || (v.Retention == "zdr" && !ip.IsPrivate()) {
			return fmt.Errorf("Device IPv4 address unavailable; ZDR requires private IPv4 addresses")
		}
	}
	if p := d.AccessPolicies[v.Network]; p.Restricted {
		found := false
		for _, r := range p.Rules {
			if r.Source == client.ID && r.Destination == model.ID && r.Protocol == "tcp" && r.Port == 8000 {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("Grant the selected client TCP 8000 to the model device in Network access first")
		}
	}
	if v.VLLMVersion != "" && !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(\.post[0-9]+)?$`).MatchString(v.VLLMVersion) {
		return fmt.Errorf("Use an exact vLLM version, for example 0.14.0, or leave blank for the existing runtime")
	}
	installRuntime := "test -x \"$runtime\" || { echo 'Install a compatible root-owned vLLM runtime first, or select an exact version in the wizard.' >&2; exit 1; }"
	if v.VLLMVersion != "" {
		installRuntime = fmt.Sprintf(`if ! test -x "$runtime"; then
  sudo test ! -e /opt/vllm/venv || { echo "Existing incomplete runtime; review it first." >&2; exit 1; }
  sudo install -d -m 0755 /opt/vllm
  sudo python3 -m venv /opt/vllm/venv
  sudo /opt/vllm/venv/bin/python -m pip install --only-binary=:all: %s
fi
/opt/vllm/venv/bin/python -c 'import importlib.metadata,sys; sys.exit(0 if importlib.metadata.version("vllm")==sys.argv[1] else "Existing runtime version mismatch")' %s`, sh("vllm=="+v.VLLMVersion), sh(v.VLLMVersion))
	}
	zdrFlags := ""
	if v.Retention == "zdr" {
		zdrFlags = " --disable-uvicorn-access-log --no-enable-prefix-caching"
		installRuntime += ` 
# Fail before model download if the installed vLLM lacks required privacy flags.
tunnelbunctl agent-vpn check-runtime "$runtime"
help=$("$runtime" serve --help=all 2>/dev/null) || { echo 'vLLM must support serve --help=all; install a reviewed compatible version.' >&2; exit 1; }
for flag in --disable-log-requests --disable-log-stats --disable-uvicorn-access-log --no-enable-prefix-caching; do
  printf '%s\n' "$help" | grep -F -- "$flag" >/dev/null || { echo "Required vLLM option unavailable: $flag" >&2; exit 1; }
done`
	}
	path := "/opt/tunnelbun-models/" + v.Name + "-" + strings.ToLower(v.Revision[:12])
	v.Script = fmt.Sprintf(`(
set -eu
# Run on the trusted NVIDIA execution host as your normal administrator.
runtime=/opt/vllm/venv/bin/vllm
hf=/opt/vllm/venv/bin/hf
%s
tunnelbunctl agent-vpn check-runtime "$runtime"
tunnelbunctl agent-vpn check-runtime "$hf"
# Require the explicitly chosen IPC capability before downloading a model.
tunnelbunctl agent-vpn capabilities | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d.get(sys.argv[1]+"_ipc_supported") is True, "Selected IPC confinement unavailable"' %s
# Stage a public model at an immutable revision, outside the workload VPN.
# A root-owned, reviewed vLLM environment is required.
modeldir=%s
if sudo test -e "$modeldir"; then
  echo "Model directory already exists; verify or remove it explicitly before retrying." >&2
  exit 1
fi
sudo install -d -m 0755 "$modeldir"
sudo env HF_HUB_DISABLE_TELEMETRY=1 "$hf" download %s --revision %s --local-dir "$modeldir" --include '*.json' '*.safetensors' '*.model' '*.txt' '*.tiktoken' '*.jinja'
sudo test -f "$modeldir/config.json"
sudo find "$modeldir" -type f -name '*.safetensors' -print -quit | grep -q .
sudo tunnelbunctl agent-vpn check-runtime "$runtime" --read-path "$modeldir"
printf 'Enter the downloaded model profile path: '
IFS= read -r profile
test -f "$profile"
# Require the exact enrolled profile address, not an automatic profile guess.
grep -Eq '^Address[[:space:]]*=[[:space:]]*%s/32([[:space:]]|,|$)' "$profile" || { echo 'Wrong model VPN profile' >&2; exit 1; }
sudo tunnelbunctl agent-vpn deploy %s "$profile" --runtime vllm --retention %s --ipc %s --gpu %s --allow %s --listen 8000 --memory-mib %d --scratch-mib 2048 --read-path "$modeldir" -- "$runtime" serve "$modeldir" --served-model-name %s --host 0.0.0.0 --port 8000 --max-model-len %d --load-format safetensors --disable-log-requests --disable-log-stats%s
sudo tunnelbunctl agent-vpn managed-status %s%s
)`, installRuntime, sh(v.IPC), sh(path), sh(v.Model), sh(v.Revision), regexp.QuoteMeta(model.IP), sh(v.Name), sh(v.Retention), sh(v.IPC), sh(v.GPU), sh(client.IP+"/32"), memory, sh(v.Model), length, zdrFlags, sh(v.Name), func() string {
		if v.Retention == "zdr" {
			return "\nsudo tunnelbunctl agent-vpn zdr-status " + sh(v.Name)
		}
		return ""
	}())
	v.ClientURL = "http://" + model.IP + ":8000/v1"
	data, _ := json.MarshalIndent(map[string]string{"provider": "vllm", "base_url": v.ClientURL, "model": v.Model}, "", "  ")
	v.PipkinConfig = string(data)
	if v.PipkinRevision != "" && !hfRevision.MatchString(v.PipkinRevision) {
		return fmt.Errorf("Pipkin source revision must be a 40-character Git commit")
	}
	install := "command -v pipkin >/dev/null || { echo 'Install Pipkin or choose a pinned source revision in the wizard.' >&2; exit 1; }\npipkin_bin=$(command -v pipkin)"
	if v.PipkinRevision != "" {
		install = fmt.Sprintf("src=$(mktemp -d)\ngit clone --no-checkout https://github.com/JakeKalstad/pipkin.git \"$src/pipkin\"\ngit -C \"$src/pipkin\" checkout --detach %s\nmake -C \"$src/pipkin\" build\npipkin_bin=\"$src/pipkin/pipkin\"\ntrap 'rm -rf -- \"$src\"' EXIT", sh(v.PipkinRevision))
	}
	// Use a separate home and never overwrite the user's existing configuration.
	// Pipkin's own application retention is not certified by the controller.
	v.PipkinScript = fmt.Sprintf(`(
set -eu
src=''
%s
home=$(mktemp -d "$HOME/.tunnelbun-pipkin.XXXXXX")
chmod 700 "$home"
mkdir -p "$home/.config/pipkin" "$home/workspace"
cat > "$home/.config/pipkin/config.json" <<'PIPKIN_CONFIG'
%s
PIPKIN_CONFIG
curl --noproxy '*' --fail --silent --show-error --connect-timeout 5 %s/models
printf 'Pipkin session files: %%s\n' "$home"
cd "$home/workspace"
env -i PATH="$PATH" HOME="$home" XDG_CONFIG_HOME="$home/.config" LISTEN_URL=http://127.0.0.1:8787 "$pipkin_bin" --web .
)`, install, v.PipkinConfig, sh(v.ClientURL))
	if v.Retention == "zdr" {
		// The native policy owns tmpfs and history. Start both preflight and
		// application inside the same zero-swap scope; never overwrite config.
		v.PipkinConfig = ""
		v.PipkinScript = fmt.Sprintf(`(
set -eu
src=''
%s
test -x "$pipkin_bin"
# Private outer scratch directory; clean it after the scoped process exits.
test "$(stat -f -c %%T /dev/shm)" = tmpfs
zdr_root=$(mktemp -d /dev/shm/tunnelbun-pipkin.XXXXXX)
chmod 700 "$zdr_root"
cleanup() { rm -rf -- "$zdr_root"; if [ -n "$src" ]; then rm -rf -- "$src"; fi; }
trap cleanup EXIT
# Check the selected client's private route before invoking any inference.
route=$(ip -4 route get %s)
printf '%%s\n' "$route" | grep -Eq '(^|[[:space:]])src[[:space:]]+%s([[:space:]]|$)' || { echo 'Run this on the selected mesh client.' >&2; exit 1; }
# Read-only input workspace, the current directory unless overridden.
workspace=${PIPKIN_WORKSPACE:-"$PWD"}
test -d "$workspace"
ulimit -c 0
systemd-run --user --scope --quiet -p MemoryAccounting=yes -p MemorySwapMax=0 \
  /usr/bin/env -i PATH="$PATH" HOME="$HOME" \
  PIPKIN_RETENTION=zdr PIPKIN_PROVIDER=vllm PIPKIN_BASE_URL=%s \
  PIPKIN_ZDR_BASE_URL=%s PIPKIN_MODEL=%s PIPKIN_ZDR_TMPFS="$zdr_root" \
  PIPKIN_ZDR_SESSION_TTL=8h LISTEN_URL=http://127.0.0.1:8787 \
  /bin/sh -eu -c '
    status=$("$1" --retention-status)
    printf "%%s\n" "$status" | python3 -c "import json,sys; d=json.load(sys.stdin); assert d.get(\"mode\")==\"zdr\" and all(d.get(k) is True for k in (\"volatile_storage\",\"filesystem_write_confinement\",\"provider_allowlist\",\"tracing_disabled\",\"configuration_valid\")), \"Native ZDR preflight failed\""
    # Model readiness check uses a literal private endpoint, not DNS or proxies.
    curl --noproxy "*" --fail --silent --show-error --connect-timeout 5 --max-time 15 "$PIPKIN_ZDR_BASE_URL/models" | python3 -c "import json,os,sys; assert any(m.get(\"id\")==os.environ[\"PIPKIN_MODEL\"] for m in json.load(sys.stdin)[\"data\"]), \"Expected model is not served\""
    echo "Local ZDR controls verified; remote service retention requires host verification."
    exec "$1" --web "$2"
  ' sh "$pipkin_bin" "$workspace"
)`, install, sh(model.IP), regexp.QuoteMeta(client.IP), sh(v.ClientURL), sh(v.ClientURL), sh(v.Model))
	}
	return nil
}

func clusterStagePlan(v aiView, prefix string) string {
	// Use explicit context and a new namespace, never mutate existing workloads.
	return fmt.Sprintf(`(
set -eu
ctx=%s
ns=%s
api=$(kubectl --context "$ctx" config view --minify -o jsonpath='{.clusters[0].cluster.server}')
python3 - "$api" %s <<'CHECK_MESH'
import ipaddress, sys, urllib.parse
u=urllib.parse.urlparse(sys.argv[1])
if u.scheme != 'https' or ipaddress.ip_address(u.hostname) not in ipaddress.ip_network(sys.argv[2]):
    raise SystemExit('Cluster API must use the selected private mesh address over HTTPS')
CHECK_MESH
kubectl --context "$ctx" get namespace "$ns" >/dev/null
kubectl --context "$ctx" -n "$ns" get pvc %s
# Refuse replacement of an existing quick-start deployment.
existing=$(kubectl --context "$ctx" -n "$ns" get deployment tunnelbun-model tunnelbun-pipkin --ignore-not-found -o name)
test -z "$existing" || { echo 'Existing quick-start deployment; use a separate namespace.' >&2; exit 1; }
# Stage public model files at the pinned revision in a new PVC subdirectory.
# This download job needs temporary HTTPS/DNS egress; inference has none.
kubectl --context "$ctx" -n "$ns" create -f - <<'TUNNELBUN_STAGE'
apiVersion: batch/v1
kind: Job
metadata: {name: tunnelbun-model-stage}
spec:
  backoffLimit: 0
  activeDeadlineSeconds: 3600
  template:
    metadata:
      labels: {app: tunnelbun-model-stage}
    spec:
      automountServiceAccountToken: false
      restartPolicy: Never
      containers:
      - name: stage
        image: %s
        command: ["/bin/sh", "-ec"]
        args:
        - |
          test ! -e /models/%s
          mkdir /models/%s
          hf download %s --revision %s --local-dir /models/%s --include '*.json' '*.safetensors' '*.model' '*.txt' '*.tiktoken' '*.jinja'
          test -f /models/%s/config.json
          find /models/%s -type f -name '*.safetensors' -print -quit | grep -q .
        env:
        - {name: HF_HUB_DISABLE_TELEMETRY, value: "1"}
        securityContext:
          allowPrivilegeEscalation: false
          capabilities: {drop: ["ALL"]}
        volumeMounts:
        - {name: model, mountPath: /models}
      volumes:
      - name: model
        persistentVolumeClaim: {claimName: %s}
TUNNELBUN_STAGE
kubectl --context "$ctx" -n "$ns" wait --for=condition=complete job/tunnelbun-model-stage --timeout=60m
kubectl --context "$ctx" -n "$ns" delete job tunnelbun-model-stage
`, sh(v.Context), sh(v.Name), sh(prefix), sh(v.PVC), v.Image, v.Name+"-"+v.Revision[:12], v.Name+"-"+v.Revision[:12], v.Model, v.Revision, v.Name+"-"+v.Revision[:12], v.Name+"-"+v.Revision[:12], v.Name+"-"+v.Revision[:12], v.PVC)
}

func clusterAIPlan(v aiView, memory, length int, prefix string) string {
	return clusterStagePlan(v, prefix) + fmt.Sprintf(`kubectl --context "$ctx" -n "$ns" apply -f - <<'TUNNELBUN_AI'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: tunnelbun-model-ingress
spec:
  podSelector:
    matchLabels: {app: tunnelbun-model}
  policyTypes: [Ingress, Egress]
  ingress:
  - from:
    - podSelector:
        matchLabels: {app: tunnelbun-pipkin}
    ports:
    - {protocol: TCP, port: 8000}
  egress: []
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: tunnelbun-model}
spec:
  replicas: 1
  selector:
    matchLabels: {app: tunnelbun-model}
  template:
    metadata:
      labels: {app: tunnelbun-model}
    spec:
      automountServiceAccountToken: false
      containers:
      - name: vllm
        image: %s
        command: ["vllm"]
        args: ["serve", "/models/%s", "--served-model-name", "%s", "--host", "0.0.0.0", "--port", "8000", "--max-model-len", "%d", "--load-format", "safetensors", "--disable-log-requests", "--disable-log-stats"]
        env:
        - {name: HF_HUB_OFFLINE, value: "1"}
        - {name: VLLM_NO_USAGE_STATS, value: "1"}
        securityContext:
          allowPrivilegeEscalation: false
          capabilities: {drop: ["ALL"]}
        resources:
          limits: {nvidia.com/gpu: 1, memory: "%dMi"}
        readinessProbe:
          httpGet: {path: /health, port: 8000}
          periodSeconds: 10
        volumeMounts:
        - {name: model, mountPath: /models, readOnly: true}
      volumes:
      - name: model
        persistentVolumeClaim: {claimName: %s, readOnly: true}
---
apiVersion: v1
kind: Service
metadata: {name: tunnelbun-model}
spec:
  selector: {app: tunnelbun-model}
  ports:
  - {port: 8000, targetPort: 8000}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: tunnelbun-pipkin}
spec:
  replicas: 1
  selector:
    matchLabels: {app: tunnelbun-pipkin}
  template:
    metadata:
      labels: {app: tunnelbun-pipkin}
    spec:
      automountServiceAccountToken: false
      containers:
      - name: pipkin
        image: %s
        env:
        - {name: LISTEN_URL, value: "http://0.0.0.0:8787"}
        - {name: PIPKIN_PROVIDER, value: "vllm"}
        - {name: PIPKIN_BASE_URL, value: "http://tunnelbun-model:8000/v1"}
        - {name: PIPKIN_MODEL, value: "%s"}
        ports:
        - {containerPort: 8787}
        securityContext:
          allowPrivilegeEscalation: false
          capabilities: {drop: ["ALL"]}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: tunnelbun-pipkin-isolation}
spec:
  podSelector:
    matchLabels: {app: tunnelbun-pipkin}
  policyTypes: [Ingress, Egress]
  ingress: []
  egress:
  - to:
    - podSelector:
        matchLabels: {app: tunnelbun-model}
    ports:
    - {protocol: TCP, port: 8000}
  - to:
    - namespaceSelector:
        matchLabels: {kubernetes.io/metadata.name: kube-system}
    ports:
    - {protocol: UDP, port: 53}
    - {protocol: TCP, port: 53}
TUNNELBUN_AI
kubectl --context "$ctx" -n "$ns" rollout status deployment/tunnelbun-model --timeout=15m
kubectl --context "$ctx" -n "$ns" rollout status deployment/tunnelbun-pipkin --timeout=5m
kubectl --context "$ctx" -n "$ns" port-forward --address 127.0.0.1 deployment/tunnelbun-pipkin 8787:8787
)`, v.Image, v.Name+"-"+v.Revision[:12], v.Model, length, memory, v.PVC, v.PipkinImage, v.Model)
}
