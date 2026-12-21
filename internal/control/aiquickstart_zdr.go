package control

import (
	"fmt"
	"strings"
)

// Strict cluster mode uses a single isolated session Job. Pipkin and vLLM
// share loopback; no DNS, model Service, public listener, or inter-pod routing
// is required. Kubernetes node/runtime and CNI are still trusted.
func clusterZDRPlan(v aiView, memory, length int, prefix string) string {
	stage := clusterStagePlan(v, prefix)
	// Demand a dedicated namespace before creating any resources. Existing
	// NetworkPolicies can widen allow rules (Kubernetes policies are additive).
	stage = strings.Replace(stage, "# Stage public model files", `# Refuse existing workloads or policies in this dedicated namespace.
existing=$(kubectl --context "$ctx" -n "$ns" get pods,deployments,statefulsets,daemonsets,jobs,cronjobs,networkpolicies,services --ignore-not-found -o name)
test -z "$existing" || { echo 'ZDR requires an otherwise empty dedicated namespace.' >&2; exit 1; }
# Stage public model files`, 1)
	modelDir := v.Name + "-" + v.Revision[:12]
	return stage + fmt.Sprintf(`echo "[4/5] Starting isolated ZDR session"
# All model staging is finished. No request has been accepted yet.
# Install deny-all before launching the session. Requires an enforcing CNI.
kubectl --context "$ctx" -n "$ns" create -f - <<'TUNNELBUN_ZDR_POLICY'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: tunnelbun-zdr-isolation}
spec:
  podSelector:
    matchLabels: {app: tunnelbun-zdr-session}
  policyTypes: [Ingress, Egress]
  ingress: []
  egress: []
TUNNELBUN_ZDR_POLICY
owned_job=0
cleanup() {
  if [ "$owned_job" != 1 ]; then echo "Session creation incomplete; keep isolation and inspect the namespace." >&2; return; fi
  kubectl --context "$ctx" -n "$ns" delete job tunnelbun-zdr-session --ignore-not-found --wait=true --timeout=90s || { echo 'ZDR session cleanup failed; delete the Job and its Pod explicitly. Network isolation retained.' >&2; return 1; }
  kubectl --context "$ctx" -n "$ns" delete networkpolicy tunnelbun-zdr-isolation --ignore-not-found >/dev/null || true
}
# Only install cleanup after this invocation owns the isolation policy.
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
stage_active || exit 1
kubectl --context "$ctx" -n "$ns" create -f - <<'TUNNELBUN_ZDR'
apiVersion: batch/v1
kind: Job
metadata: {name: tunnelbun-zdr-session}
spec:
  backoffLimit: 0
  activeDeadlineSeconds: 28800
  ttlSecondsAfterFinished: 0
  template:
    metadata:
      labels: {app: tunnelbun-zdr-session}
    spec:
      automountServiceAccountToken: false
      enableServiceLinks: false
      restartPolicy: Never
      hostNetwork: false
      hostPID: false
      hostIPC: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        runAsGroup: 1000
        fsGroup: 1000
        seccompProfile: {type: RuntimeDefault}
      containers:
      - name: model
        image: %s
        command: ["/bin/sh", "-ec"]
        args:
        - |
          ulimit -c 0
          # Refuse swap unless the actual container cgroup has a zero ceiling.
          python3 - <<'NO_SWAP'
          from pathlib import Path
          import sys
          def no_swap():
              if len(Path("/proc/swaps").read_text().splitlines()) == 1:
                  return True
              entries = [l[3:] for l in Path("/proc/self/cgroup").read_text().splitlines() if l.startswith("0::/")]
              if len(entries) != 1:
                  return False
              base = Path("/sys/fs/cgroup")
              p = base / entries[0].lstrip("/")
              while p == base or base in p.parents:
                  try:
                      if (p / "memory.swap.max").read_text().strip() == "0":
                          return True
                  except OSError:
                      pass
                  if p == base:
                      break
                  p = p.parent
              return False
          try:
              ok = no_swap()
          except OSError:
              ok = False
          if not ok:
              sys.exit("Strict inference requires disabled swap or memory.swap.max=0")
          NO_SWAP
          test "$(stat -f -c %%T /tmp)" = tmpfs
          test "$(stat -f -c %%T /dev/shm)" = tmpfs
          # No request payloads to container logs, no network or persistent cache.
          exec vllm serve /models/%s --served-model-name %s --host 127.0.0.1 --port 8000 --max-model-len %d --load-format safetensors --disable-log-requests --disable-log-stats --disable-uvicorn-access-log --no-enable-prefix-caching >/dev/null 2>&1
        env:
        - {name: HOME, value: "/tmp"}
        - {name: TMPDIR, value: "/tmp"}
        - {name: XDG_CACHE_HOME, value: "/tmp/cache"}
        - {name: HF_HUB_OFFLINE, value: "1"}
        - {name: HF_HUB_DISABLE_TELEMETRY, value: "1"}
        - {name: VLLM_NO_USAGE_STATS, value: "1"}
        - {name: VLLM_DO_NOT_TRACK, value: "1"}
        - {name: VLLM_CONFIGURE_LOGGING, value: "0"}
        - {name: PYTHONDONTWRITEBYTECODE, value: "1"}
        securityContext:
          readOnlyRootFilesystem: true
          allowPrivilegeEscalation: false
          capabilities: {drop: ["ALL"]}
        resources:
          limits: {nvidia.com/gpu: 1, memory: "%dMi"}
        readinessProbe:
          exec:
            command: ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).close()"]
          periodSeconds: 10
          timeoutSeconds: 3
        volumeMounts:
        - {name: model, mountPath: /models, readOnly: true}
        - {name: model-tmp, mountPath: /tmp}
        - {name: model-shm, mountPath: /dev/shm}
      - name: pipkin
        image: %s
        command: ["/bin/sh", "-ec"]
        args:
        - |
          ulimit -c 0
          mkdir -p /tmp/workspace
          status=$(pipkin --retention-status) || { echo 'Native Pipkin ZDR preflight failed' >&2; exit 1; }
          for field in '"mode":"zdr"' '"volatile_storage":true' '"filesystem_write_confinement":true' '"provider_allowlist":true' '"tracing_disabled":true' '"configuration_valid":true'; do
            printf '%%s\n' "$status" | grep -F "$field" >/dev/null || { echo 'Pipkin is not ZDR capable' >&2; exit 1; }
          done
          exec pipkin --web /tmp/workspace >/dev/null 2>&1
        env:
        - {name: HOME, value: "/tmp"}
        - {name: PIPKIN_RETENTION, value: "zdr"}
        - {name: PIPKIN_PROVIDER, value: "vllm"}
        - {name: PIPKIN_BASE_URL, value: "http://127.0.0.1:8000/v1"}
        - {name: PIPKIN_ZDR_BASE_URL, value: "http://127.0.0.1:8000/v1"}
        - {name: PIPKIN_MODEL, value: "%s"}
        - {name: PIPKIN_ZDR_TMPFS, value: "/dev/shm"}
        - {name: PIPKIN_ZDR_SESSION_TTL, value: "8h"}
        - {name: PIPKIN_WEB_CONTAINER, value: "0"}
        - {name: LISTEN_URL, value: "http://127.0.0.1:8787"}
        securityContext:
          readOnlyRootFilesystem: true
          allowPrivilegeEscalation: false
          capabilities: {drop: ["ALL"]}
        resources:
          limits: {memory: "2048Mi"}
        readinessProbe:
          exec:
            command: ["/bin/sh", "-ec", "awk '$2==\"0100007F:2253\" && $4==\"0A\" {ok=1} END {exit !ok}' /proc/net/tcp"]
          periodSeconds: 5
        volumeMounts:
        - {name: pipkin-tmp, mountPath: /tmp}
        - {name: pipkin-shm, mountPath: /dev/shm}
      volumes:
      - name: model
        persistentVolumeClaim: {claimName: %s, readOnly: true}
      - name: model-tmp
        emptyDir: {medium: Memory, sizeLimit: "1024Mi"}
      - name: model-shm
        emptyDir: {medium: Memory, sizeLimit: "1024Mi"}
      - name: pipkin-tmp
        emptyDir: {medium: Memory, sizeLimit: "128Mi"}
      - name: pipkin-shm
        emptyDir: {medium: Memory, sizeLimit: "1024Mi"}
TUNNELBUN_ZDR
owned_job=1
stage_active || { echo 'Cancellation detected during session creation.' >&2; exit 1; }
kubectl --context "$ctx" -n "$ns" delete job tunnelbun-model-stage --cascade=foreground --wait=true --timeout=90s
pod=''
for i in $(seq 1 60); do
  pod=$(kubectl --context "$ctx" -n "$ns" get pods -l job-name=tunnelbun-zdr-session -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)
  test -z "$pod" || break
  sleep 1
done
test -n "$pod" || { echo 'ZDR Pod did not appear.' >&2; exit 1; }
kubectl --context "$ctx" -n "$ns" wait --for=condition=Ready "pod/$pod" --timeout=15m
echo '[5/5] Local session ready. CNI enforcement, node retention and inference require live verification.'
kubectl --context "$ctx" -n "$ns" port-forward --address 127.0.0.1 "pod/$pod" 8787:8787
)
`, v.Image, modelDir, v.Model, length, memory, v.PipkinImage, v.Model, v.PVC)
}
