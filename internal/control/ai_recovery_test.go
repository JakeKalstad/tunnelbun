package control

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"tunnelbun/internal/core"
)

func TestRecoverCompletedGPU(t *testing.T) {
	v := aiView{Target: "cluster-local", Context: "tunnelbun-gpu", ExpectedAPI: "https://127.0.0.1:32783", ConnectorNS: "tb-apps"}
	p := core.AIPlan{Namespace: "ai-example", Model: "Qwen/Qwen3-0.6B", Revision: strings.Repeat("a", 40), VLLM: "vllm/vllm-openai@sha256:" + strings.Repeat("b", 64), Pipkin: "ghcr.io/example/pipkin@sha256:" + strings.Repeat("c", 64), PVC: "models", Retention: "zdr", Binding: core.Hash(v.Context + "\x00" + v.ExpectedAPI + "\x00" + v.ConnectorNS), MemoryMiB: 8192, ContextTokens: 4096, StorageGiB: 20}
	for _, mode := range []string{"zdr", "standard"} {
		p.Retention = mode
		s, e := aiRecoverGPU(v, core.Data{}, p)
		if e != nil {
			t.Fatal(e)
		}
		checkPlan(t, s)
		for _, bad := range []string{"create namespace", "<<'MODEL_PVC'", "<<'AI_GPU_CHECK'", "%!"} {
			if strings.Contains(s, bad) {
				t.Fatal(bad)
			}
		}
		for _, want := range []string{"ai-checkpoint.py recover", "ai-cancelled", "insecure-skip-tls-verify", "TUNNELBUN_STAGE", "ai-checkpoint.py stage", "flock -n 9"} {
			if !strings.Contains(s, want) {
				t.Fatal(want)
			}
		}
	}
	v.ZDR = true
	if _, e := aiRecoverGPU(v, core.Data{}, p); e == nil {
		t.Fatal("standard recovery under ZDR")
	}
	v.ZDR = false
	v.ExpectedAPI = "https://127.0.0.1:1234"
	if _, e := aiRecoverGPU(v, core.Data{}, p); e == nil {
		t.Fatal("changed binding")
	}
}

func TestAIRecoverableCheckpointPhases(t *testing.T) {
	for _, phase := range []string{"gpu", "gpu_complete", "download", "download_complete"} {
		if !aiCheckpointPhase(phase) {
			t.Fatal(phase)
		}
	}
	for _, phase := range []string{"ready", "empty", "paused", "starting", "failed", "unavailable"} {
		if aiCheckpointPhase(phase) {
			t.Fatal(phase)
		}
	}
}

// Execute the actual generated launcher, with the real local checkpoint helper
// and a fake Kubernetes API. This catches shell/manifest integration failures
// that string assertions and isolated waiter tests cannot.
func TestAIGPUToInferenceLauncher(t *testing.T) {
	if err := exec.Command("python3", "-c", "import yaml").Run(); err != nil {
		t.Skip("fixture needs PyYAML")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	v := aiView{Target: "cluster-local", Context: "tunnelbun-gpu", ExpectedAPI: "https://127.0.0.1:32783", ConnectorNS: "tb-apps", Name: "ai-example", Model: "Qwen/Qwen3-0.6B", Revision: strings.Repeat("a", 40), Image: "vllm/vllm-openai@sha256:" + strings.Repeat("b", 64), PipkinImage: "ghcr.io/example/pipkin@sha256:" + strings.Repeat("c", 64), PVC: "models", Memory: "8192", ContextLength: "4096", StorageGiB: 20, MinVRAM: 4, Provision: true}
	for _, mode := range []string{"standard", "zdr"} {
		t.Run(mode, func(t *testing.T) {
			v.Retention = mode
			if err := v.generate(core.Data{}); err != nil {
				t.Fatal(err)
			}
			tmp := t.TempDir()
			fake := filepath.Join(tmp, "kubectl")
			if err := os.WriteFile(fake, []byte("#!/bin/sh\nexec python3 "+sh(filepath.Join(root, "tests/fixtures/ai-kubectl.py"))+" \"$@\"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			state := filepath.Join(tmp, "state.json")
			initial := `{"api":"https://127.0.0.1:32783","jobs":{},"created":[]}`
			if mode == "zdr" {
				initial = `{"api":"https://127.0.0.1:32783","jobs":{},"created":[],"interrupt_before_stage":true}`
			}
			if err := os.WriteFile(state, []byte(initial), 0600); err != nil {
				t.Fatal(err)
			}
			run := func(script string) ([]byte, error) {
				ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, "sh", "-c", script)
				cmd.Dir = root
				cmd.Env = append(os.Environ(), "PATH="+tmp+":"+os.Getenv("PATH"), "HOME="+tmp, "FAKE_AI_STATE="+state)
				return cmd.CombinedOutput()
			}
			out, err := run(v.Script)
			if mode == "zdr" {
				if err == nil || !strings.Contains(string(out), "GPU verification passed") {
					t.Fatalf("expected interruption after completed GPU probe: %v\n%s", err, out)
				}
				p := core.AIPlan{Namespace: v.Name, Model: v.Model, Revision: v.Revision, VLLM: v.Image, Pipkin: v.PipkinImage, PVC: v.PVC, Retention: mode, Binding: core.Hash(v.Context + "\x00" + v.ExpectedAPI + "\x00" + v.ConnectorNS), MemoryMiB: 8192, ContextTokens: 4096, StorageGiB: 20}
				script, e := aiRecoverGPU(v, core.Data{}, p)
				if e != nil {
					t.Fatal(e)
				}
				out, err = run(script)
			}
			if err != nil {
				t.Fatalf("launcher failed: %v\n%s", err, out)
			}
			body, err := os.ReadFile(state)
			if err != nil {
				t.Fatal(err)
			}
			var result struct {
				Created          []string
				Forwarded        bool
				PodStatusChecked bool `json:"pod_status_checked"`
				Claims           map[string]struct {
					Metadata struct {
						Annotations map[string]string
						Labels      map[string]string
					}
				}
				Applied []struct {
					Kind     string
					Metadata struct{ Name string }
					Spec     struct {
						Template struct {
							Spec struct {
								Volumes []struct {
									PersistentVolumeClaim struct{ ClaimName string }
								}
							}
						}
					}
				}
			}
			if err := json.Unmarshal(body, &result); err != nil {
				t.Fatal(err)
			}
			if !result.Forwarded || len(result.Created) < 2 || result.Created[0] != "tunnelbun-ai-gpu-check" || result.Created[1] != "tunnelbun-model-stage" {
				t.Fatalf("launcher did not reach private port forwarding: %+v", result)
			}
			if _, ok := result.Claims[v.PVC]; !ok {
				t.Fatal("model claim missing")
			}
			claim, exists := result.Claims["tunnelbun-workspace"]
			if mode == "zdr" {
				if exists || len(result.Claims) != 1 || !result.PodStatusChecked {
					t.Fatal("ZDR must use only model storage and verify Pod readiness before forwarding")
				}
			} else {
				if !exists || len(result.Claims) != 2 || claim.Metadata.Annotations["tunnelbun.io/workspace-namespace-uid"] != v.Name+"-uid" || claim.Metadata.Labels["tunnelbun.io/pipkin-workspace"] != "true" {
					t.Fatal("standard workspace claim missing or not bound to namespace UID")
				}
				mounted := false
				for _, obj := range result.Applied {
					if obj.Kind == "Deployment" && obj.Metadata.Name == "tunnelbun-pipkin" {
						for _, volume := range obj.Spec.Template.Spec.Volumes {
							mounted = mounted || volume.PersistentVolumeClaim.ClaimName == "tunnelbun-workspace"
						}
					}
				}
				if !mounted {
					t.Fatal("Pipkin did not mount persistent workspace claim")
				}
			}

		})
	}
}

func TestAICheckpointModeUnknown(t *testing.T) {
	p := core.AIPlan{Retention: "zdr"}
	w := aiWatch{Seen: time.Now(), Status: aiStatus{Phase: "gpu_complete"}}
	if !aiRecoveryEligible(w, p, false) {
		t.Fatal("a completed GPU check with no reported retention mode must be recoverable")
	}
	w.Status.Mode = "standard"
	if aiRecoveryEligible(w, p, false) {
		t.Fatal("mismatched retention mode")
	}
	w.Status.Mode = "zdr"
	if aiRecoveryEligible(w, p, true) {
		t.Fatal("recovery while lifecycle operation pending")
	}
}
