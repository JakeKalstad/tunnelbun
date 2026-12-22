package control

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"tunnelbun/internal/core"
)

func checkPlan(t *testing.T, script string) {
	t.Helper()
	if script == "" || strings.Contains(script, "%!") {
		t.Fatal("invalid script:", script)
	}
	cmd := exec.Command("bash", "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatal(e, string(out), script)
	}
}

func TestAIPlans(t *testing.T) {
	data := core.Data{Networks: []core.Network{{ID: "test", Prefix: "10.203.1.0/24"}}, Nodes: map[string]core.Node{
		"model":  {ID: "model", Network: "test", IP: "10.203.1.2", Static: true},
		"client": {ID: "client", Network: "test", IP: "10.203.1.3"},
	}}
	v := aiView{Network: "test", Target: "network", Ready: true, Name: "inference", Model: "Qwen/Qwen3-0.6B", Revision: strings.Repeat("a", 40), Memory: "8192", ContextLength: "4096", Retention: "zdr", GPU: "GPU-12345678-1234-1234-1234-123456789abc", ModelDevice: "model", Client: "client", PipkinRevision: strings.Repeat("b", 40), VLLMVersion: "0.14.0"}
	if e := v.generate(data); e != nil {
		t.Fatal(e)
	}
	checkPlan(t, v.Script)
	checkPlan(t, v.PipkinScript)
	for _, want := range []string{"--retention 'zdr'", "--allow '10.203.1.3/32'", "--disable-log-requests", "--disable-log-stats", "--disable-uvicorn-access-log", "--no-enable-prefix-caching", "--load-format safetensors", "--revision '" + v.Revision + "'"} {
		if !strings.Contains(v.Script, want) {
			t.Fatal("missing", want)
		}
	}
	for _, want := range []string{"PIPKIN_RETENTION=zdr", "PIPKIN_ZDR_TMPFS=\"$zdr_root\"", "/dev/shm/tunnelbun-pipkin.", "PIPKIN_ZDR_BASE_URL='http://10.203.1.2:8000/v1'", "MemorySwapMax=0", "--retention-status", "configuration_valid", "filesystem_write_confinement", "ip -4 route get", "PIPKIN_WORKSPACE"} {
		if !strings.Contains(v.PipkinScript, want) {
			t.Fatal("missing", want)
		}
	}
	if v.PipkinConfig != "" || strings.Contains(v.PipkinScript, "config.json") {
		t.Fatal("ZDR imported persistent config")
	}
	v.Model = "x/y'; id"
	if v.generate(data) == nil {
		t.Fatal("shell input accepted")
	}
	v.Model = "Qwen/Qwen3-0.6B"
	data.AccessPolicies = map[string]core.AccessPolicy{"test": {Restricted: true}}
	if v.generate(data) == nil {
		t.Fatal("missing grant accepted")
	}
	v.Target = "cluster"
	v.Context = "k3d-dev"
	v.PVC = "models"
	v.Image = "vllm/vllm-openai@sha256:" + strings.Repeat("a", 64)
	v.PipkinImage = "ghcr.io/example/pipkin@sha256:" + strings.Repeat("b", 64)
	if err := v.generate(data); err != nil {
		t.Fatal(err)
	}
	checkPlan(t, v.Script)
	for _, want := range []string{"name: tunnelbun-zdr-session", "ttlSecondsAfterFinished: 0", "activeDeadlineSeconds: 28800", "ingress: []", "egress: []", "PIPKIN_RETENTION, value: \"zdr\"", "http://127.0.0.1:8000/v1", "readOnlyRootFilesystem: true", "memory.swap.max", "medium: Memory", "no-enable-prefix-caching", "--retention-status", "port-forward --address 127.0.0.1", "delete job tunnelbun-zdr-session"} {
		if !strings.Contains(v.Script, want) {
			t.Fatal("missing", want)
		}
	}
	if strings.Contains(v.Script, "kind: Service") || strings.Contains(v.Script, "0.0.0.0:8787") {
		t.Fatal("cluster ZDR exposed a service")
	}
	v.Retention = "standard"
	if e := v.generate(data); e != nil {
		t.Fatal(e)
	}
	checkPlan(t, v.Script)
	for _, want := range []string{"kind: Job", "--revision " + v.Revision, "kind: NetworkPolicy", "--address 127.0.0.1", "10.203.1.0/24"} {
		if !strings.Contains(v.Script, want) {
			t.Fatal("missing", want)
		}
	}
	if strings.Contains(v.Script, "NodePort") || strings.Contains(v.Script, "LoadBalancer") {
		t.Fatal("public service generated")
	}
}

// Execute the generated client script against mock tools: the older binary
// must never reach readiness or the web entrypoint. This is an application
// contract test, not a kernel or real systemd test.
func TestZDRLauncherRejectsOldPipkin(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is required by the launcher")
	}
	if _, err := os.Stat("/dev/shm"); err != nil {
		t.Skip("Linux tmpfs required")
	}
	d := t.TempDir()
	fake := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(d, name), []byte("#!/bin/sh\nset -eu\n"+body+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	fake("ip", "echo '10.203.1.2 dev wg0 src 10.203.1.3'")
	fake("systemd-run", `case "$*" in *MemorySwapMax=0*) ;; *) exit 99;; esac
while [ "$1" != /usr/bin/env ]; do shift; done
exec "$@"`)
	fake("pipkin", `if [ "$1" = "--retention-status" ]; then echo '{"mode":"standard"}'; else echo 'UNEXPECTED_WEB'; fi`)
	fake("curl", "echo UNEXPECTED_CURL >&2; exit 99")
	data := core.Data{Networks: []core.Network{{ID: "test", Prefix: "10.203.1.0/24"}}, Nodes: map[string]core.Node{
		"model":  {ID: "model", Network: "test", IP: "10.203.1.2", Static: true},
		"client": {ID: "client", Network: "test", IP: "10.203.1.3"},
	}}
	v := aiView{Network: "test", Target: "network", Ready: true, Name: "inference", Model: "Qwen/test", Revision: strings.Repeat("a", 40), Memory: "8192", ContextLength: "4096", Retention: "zdr", GPU: "GPU-12345678-1234-1234-1234-123456789abc", ModelDevice: "model", Client: "client"}
	if err := v.generate(data); err != nil {
		t.Fatal(err)
	}
	run := func() ([]byte, error) {
		cmd := exec.Command("bash", "-c", v.PipkinScript)
		cmd.Dir = d
		cmd.Env = []string{"PATH=" + d + ":" + os.Getenv("PATH"), "HOME=" + d}
		return cmd.CombinedOutput()
	}
	out, err := run()
	if err == nil || !strings.Contains(string(out), "Native ZDR preflight failed") || strings.Contains(string(out), "UNEXPECTED_") {
		t.Fatalf("old binary not rejected safely: %v %s", err, out)
	}
	fake("pipkin", `test "$PIPKIN_RETENTION" = zdr
test "$PIPKIN_ZDR_BASE_URL" = http://10.203.1.2:8000/v1
test -d "$PIPKIN_ZDR_TMPFS"
if [ "$1" = "--retention-status" ]; then
 echo '{"mode":"zdr","volatile_storage":true,"filesystem_write_confinement":true,"provider_allowlist":true,"tracing_disabled":true,"configuration_valid":true}'
else
 echo "WEB_STARTED"
fi`)
	fake("curl", `echo '{"data":[{"id":"Qwen/test"}]}'`)
	out, err = run()
	if err != nil || !strings.Contains(string(out), "WEB_STARTED") {
		t.Fatalf("native contract failed: %v %s", err, out)
	}
}

func TestLocalClusterAIPlans(t *testing.T) {
	v := aiView{Target: "cluster-local", Name: "private-model", Model: "Qwen/Qwen3-0.6B", Revision: strings.Repeat("a", 40), Memory: "8192", ContextLength: "4096", Retention: "zdr", Context: "kind-dev", PVC: "models", Image: "vllm/vllm-openai@sha256:" + strings.Repeat("a", 64), PipkinImage: "ghcr.io/example/pipkin@sha256:" + strings.Repeat("b", 64)}
	for _, mode := range []string{"zdr", "standard"} {
		v.Retention = mode
		if err := v.generate(core.Data{}); err != nil {
			t.Fatal(err)
		}
		checkPlan(t, v.Script)
		if mode == "standard" {
			for _, want := range []string{"ai-workspace-storage.py", "claimName: tunnelbun-workspace", "PIPKIN_OUTPUT_DIR", "PIPKIN_CONFIG", "http://127.0.0.1:8787", "strategy: {type: Recreate}"} {
				if !strings.Contains(v.Script, want) {
					t.Fatal("missing persistent workspace contract", want)
				}
			}
		} else if strings.Contains(v.Script, "tunnelbun-workspace") || strings.Contains(v.Script, "ai-workspace-storage.py") {
			t.Fatal("ZDR includes persistent workspace")
		}
		for _, want := range []string{"127.0.0.0/8", "create namespace", "storage: 20Gi", "port-forward --address 127.0.0.1"} {
			if !strings.Contains(v.Script, want) {
				t.Fatal("missing", want)
			}
		}
	}
	v.Target = "cluster"
	if v.generate(core.Data{}) == nil {
		t.Fatal("mesh plan accepted without network")
	}
}
