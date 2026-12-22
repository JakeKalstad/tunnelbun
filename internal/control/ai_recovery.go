package control

import (
	"fmt"
	"strconv"
	"strings"
	"tunnelbun/internal/core"
)

func aiCheckpointPhase(phase string) bool {
	return phase == "gpu" || phase == "gpu_complete" || phase == "download" || phase == "download_complete"
}

// A GPU or staging Job cannot report the namespace retention label through
// the scoped connector. The saved plan is authoritative; the local launcher
// checks the actual namespace before any mutation.
func aiRecoveryEligible(w aiWatch, p core.AIPlan, busy bool) bool {
	return !busy && w.Fresh() && aiCheckpointPhase(w.Status.Phase) &&
		(w.Status.Mode == "" || w.Status.Mode == p.Retention)
}

// Recovery is explicitly local. Never recreate a cancelled or retired session.
// The checkpoint helper verifies the live namespace and original resources before
// the fixed staging manifest may be created or resumed.
func aiRecoverGPU(v aiView, d core.Data, p core.AIPlan) (string, error) {
	if !p.Valid() || p.Binding != core.Hash(v.Context+"\x00"+v.ExpectedAPI+"\x00"+v.ConnectorNS) {
		return "", fmt.Errorf("workspace binding changed")
	}
	v.Name, v.Model, v.Revision, v.Image, v.PipkinImage, v.PVC, v.Retention = p.Namespace, p.Model, p.Revision, p.VLLM, p.Pipkin, p.PVC, p.Retention
	v.Memory, v.ContextLength, v.StorageGiB = strconv.Itoa(p.MemoryMiB), strconv.Itoa(p.ContextTokens), p.StorageGiB
	v.Provision = true
	if err := v.generate(d); err != nil {
		return "", err
	}
	script := v.Script
	start := strings.Index(script, "printf '[1/5]")
	end := strings.Index(script, "# Refuse replacement of an existing quick-start deployment.")
	if start < 0 || end <= start {
		return "", fmt.Errorf("unsupported recovery plan")
	}
	probe := aiGPUPreflight(v)
	manifestStart := strings.Index(probe, "apiVersion: batch/v1")
	manifestEnd := strings.Index(probe, "\nAI_GPU_CHECK\n")
	if manifestStart < 0 || manifestEnd <= manifestStart {
		return "", fmt.Errorf("unsupported GPU verification manifest")
	}
	guard := fmt.Sprintf(`# Reuse the original namespace, PVC and completed GPU or model Job.
launch_allowed() {
  stopped=$(kubectl --context "$ctx" get namespace "$ns" --request-timeout=10s -o jsonpath='{.metadata.annotations.tunnelbun\.io/ai-cancelled}') || return 1
  test -z "$stopped"
}
launch_allowed || exit 1
python3 deploy/ai-checkpoint.py recover "$ctx" "$ns" %s %s %s %s %s <<'AI_RECOVERY_PROBE'
%s
AI_RECOVERY_PROBE
launch_allowed || exit 1
`, sh(p.Retention), sh(p.PVC), sh(strconv.Itoa(p.StorageGiB)+"Gi"), sh(p.VLLM), sh(strconv.Itoa(p.MemoryMiB)+"Mi"), probe[manifestStart:manifestEnd])
	return script[:start] + guard + script[end:], nil
}
