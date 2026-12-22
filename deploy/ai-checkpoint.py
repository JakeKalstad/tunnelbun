#!/usr/bin/env python3
"""Local guided AI checkpoint verification. No controller calls, logs or secrets."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import copy
import importlib.util

_storage_spec = importlib.util.spec_from_file_location("ai_workspace_storage", Path(__file__).with_name("ai-workspace-storage.py"))
_storage = importlib.util.module_from_spec(_storage_spec)
_storage_spec.loader.exec_module(_storage)

GPU = "tunnelbun-ai-gpu-check"
STAGE = "tunnelbun-model-stage"
RECHECK = "tunnelbun-ai-gpu-recheck"


class CheckpointError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise CheckpointError(message)


def job_state(job):
    if job.get("metadata", {}).get("deletionTimestamp"):
        return "failed"
    conditions = {c["type"] for c in job.get("status", {}).get("conditions", [])
                  if c.get("status") == "True"}
    if conditions.intersection(("Failed", "FailureTarget")):
        return "failed"
    return "complete" if "Complete" in conditions else "pending"


def kubectl(ctx, ns, *args, data=None):
    cmd = ["kubectl", "--context", ctx, "--request-timeout=20s"]
    if ns:
        cmd += ["-n", ns]
    return subprocess.run(cmd + list(args), input=data, text=True, check=True,
                          stdout=subprocess.PIPE, timeout=30).stdout


def read(ctx, ns, *args):
    return json.loads(kubectl(ctx, ns, *args, "-o", "json"))


def get_job(ctx, ns, name):
    out = kubectl(ctx, ns, "get", "job", name, "--ignore-not-found", "-o", "json")
    if not out.strip():
        return None
    obj = json.loads(out)
    if obj.get("kind") == "List" and not obj.get("items"):
        return None
    require(obj.get("kind") == "Job" and obj.get("metadata", {}).get("name") == name,
            "Unexpected Job response")
    return obj


def lock_path(ctx, ns, endpoint):
    # Private, persistent lock; never unlink a lock file while another process
    # might hold its inode. Same endpoint/namespace is locked across launchers.
    root = Path.home() / ".config" / "tunnelbun" / "ai-launch"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and not info.st_mode & 0o077, "AI launcher lock directory is not private")
    name = hashlib.sha256((endpoint.rstrip("/") + "\0" + ns).encode()).hexdigest()
    path = root / (name + ".lock")
    fd = os.open(path, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and not info.st_mode & 0o077, "AI launcher lock is not private")
    finally:
        os.close(fd)
    return str(path)


def workspace(ctx, ns, mode, pvc, storage):
    obj = read(ctx, "", "get", "namespace", ns)
    meta = obj["metadata"]
    labels = meta.get("labels", {})
    require(not meta.get("deletionTimestamp") and
            not meta.get("annotations", {}).get("tunnelbun.io/ai-cancelled"),
            "Workspace is cancelled or being deleted")
    require(labels.get("tunnelbun.io/ai-managed") == "true"
            and labels.get("tunnelbun.io/ai-retention") == mode
            and labels.get("pod-security.kubernetes.io/enforce") == "restricted",
            "Workspace labels changed")
    claims = read(ctx, ns, "get", "pvc")["items"]
    model_claims = [c for c in claims if c["metadata"]["name"] == pvc]
    extra = [c for c in claims if c["metadata"]["name"] != pvc]
    require(len(model_claims) == 1 and (not extra or
            (mode == "standard" and pvc != _storage.NAME and len(extra) == 1
             and _storage.valid_claim(extra[0], meta.get("uid")))),
            "Unexpected model or workspace storage")
    claim = model_claims[0]
    require(not claim["metadata"].get("deletionTimestamp")
            and quantity(claim["spec"]["resources"]["requests"]["storage"]) == quantity(storage)
            and (claim["status"]["phase"] == "Bound" or
                 (claim["status"]["phase"] == "Pending" and not claim["spec"].get("volumeName"))),
            "Storage changed or unusable")


def quantity(value):
    # Kubernetes canonically returns e.g. 8192Mi as 8Gi.
    match = re.fullmatch(r"([0-9]+)([KMGTEP]i)?", str(value))
    require(match is not None, "Unsupported resource quantity")
    return int(match[1]) * (1024 ** ("KMGTEP".index(match[2][0]) + 1) if match[2] else 1)


def probe_valid(job, image, memory):
    require(job_state(job) == "complete", "GPU check not complete")
    spec = job["spec"]["template"]["spec"]
    containers = spec["containers"]
    require(len(containers) == 1 and not spec.get("initContainers")
            and not spec.get("hostNetwork") and not spec.get("hostPID") and not spec.get("hostIPC")
            and spec.get("automountServiceAccountToken") is False, "GPU probe changed")
    c = containers[0]
    require(c["name"] == "gpu" and c["image"] == image
            and c["command"] == ["python3", "-c"]
            and quantity(c["resources"]["limits"]["memory"]) == quantity(memory)
            and str(c["resources"]["limits"]["nvidia.com/gpu"]) == "1",
            "GPU check differs from saved plan")
    # Older saved plans did not preserve the estimate. Accept only the original
    # fixed probe and its original bounded threshold, not an arbitrary script.
    expected = ('import torch\n'
                'assert torch.cuda.is_available(), "CUDA unavailable; check NVIDIA device plugin and drivers"\n'
                'free, total = torch.cuda.mem_get_info()\n'
                'print("GPU:", torch.cuda.get_device_name(0), "VRAM MiB:", total // (1024 * 1024), "free MiB:", free // (1024 * 1024))\n'
                'assert free >= THRESHOLD * 1024**3, "Estimated weights and runtime exceed free GPU memory; choose a smaller or quantized model"')
    require(len(c["args"]) == 1, "GPU check changed")
    # UX-15 added an import/CLI compatibility check. Accept the exact
    # reviewed script, not arbitrary prefixes or suffixes.
    current = expected.replace('import torch\n',
        'import subprocess\nimport torch\n'
        'subprocess.run(["vllm", "serve", "--help"], check=True, timeout=120, stdout=subprocess.DEVNULL)\n', 1)
    match = next((m for script in (expected, current)
                  if (m := re.fullmatch(re.escape(script).replace("THRESHOLD", r"([0-9]{1,4})"),
                                        c["args"][0].strip()))), None)
    require(match and int(match[1]) <= 1024, "GPU check changed")
    return int(match[1])


def inventory(ctx, ns, jobs):
    items = read(ctx, ns, "get",
                 "pods,deployments,statefulsets,daemonsets,jobs,cronjobs,networkpolicies,services,replicasets")["items"]
    owners = {j["metadata"]["uid"]: j["metadata"]["name"] for j in jobs if j}
    for obj in items:
        meta = obj["metadata"]
        require(not meta.get("deletionTimestamp"), "Workspace resource is being deleted")
        if obj["kind"] == "Job" and owners.get(meta.get("uid")) == meta.get("name"):
            continue
        if obj["kind"] == "Pod" and any(
                o.get("controller") is True and o.get("kind") == "Job"
                and owners.get(o.get("uid")) == o.get("name")
                for o in meta.get("ownerReferences", [])):
            continue
        raise CheckpointError("Unexpected workload; recovery refused")


def subset(wanted, live):
    """Kubernetes adds defaulted fields; all intentional fields must match."""
    if isinstance(wanted, dict):
        return isinstance(live, dict) and all(k in live and subset(v, live[k]) for k, v in wanted.items())
    if isinstance(wanted, list):
        return isinstance(live, list) and len(live) == len(wanted) and all(
            subset(a, b) for a, b in zip(wanted, live))
    return wanted == live


def stage_matches(expected, live):
    require(job_state(live) != "failed", "Model staging failed or is being deleted; no automatic retry")
    require(subset(expected["spec"], live["spec"]), "Model staging differs from saved plan")
    spec = live["spec"]["template"]["spec"]
    require(not any(spec.get(k) for k in ("initContainers", "ephemeralContainers", "hostNetwork",
                "hostPID", "hostIPC", "nodeName", "imagePullSecrets")),
            "Model staging has unexpected privileges or scheduling")
    require(not spec.get("serviceAccountName") or spec["serviceAccountName"] == "default",
            "Model staging service account changed")
    require(not any(c.get("envFrom") or c.get("lifecycle") or c.get("securityContext", {}).get("privileged")
                    for c in spec["containers"]), "Model staging container changed")


def probe_spec_matches(expected, live):
    wanted = copy.deepcopy(expected["spec"])
    actual = copy.deepcopy(live["spec"])
    for spec in (wanted, actual):
        for c in spec["template"]["spec"]["containers"]:
            for key in ("limits", "requests"):
                resources = c.get("resources", {}).get(key, {})
                if "memory" in resources:
                    resources["memory"] = quantity(resources["memory"])
                if "nvidia.com/gpu" in resources:
                    resources["nvidia.com/gpu"] = str(resources["nvidia.com/gpu"])
    return subset(wanted, actual)


def revalidate(ctx, ns, mode, pvc, storage, image, memory, gpu, stage, manifest):
    expected = json.loads(kubectl(ctx, ns, "create", "--dry-run=client", "-f", "-", "-o", "json", data=manifest))
    require(expected["kind"] == "Job" and expected["metadata"]["name"] == GPU, "Invalid GPU verification manifest")
    # Old plans did not save the VRAM floor. Never lower the original floor.
    if gpu:
        floor = probe_valid(gpu, image, memory)
        c = expected["spec"]["template"]["spec"]["containers"][0]
        c["args"][0] = re.sub(r"assert free >= ([0-9]+) \* 1024\*\*3", lambda m: "assert free >= %d * 1024**3" % max(floor, int(m[1])), c["args"][0])
    existing = get_job(ctx, ns, RECHECK)
    inventory(ctx, ns, (gpu, stage, existing))
    if gpu and probe_spec_matches(expected, gpu) and not existing:
        return
    require(gpu is not None, "Original GPU verification missing; cannot establish upgrade threshold")
    expected["metadata"]["name"] = RECHECK
    annotations = expected["metadata"].setdefault("annotations", {})
    annotations["tunnelbun.io/gpu-checkpoint"] = gpu["metadata"]["uid"]
    annotations["tunnelbun.io/verification-digest"] = hashlib.sha256(json.dumps(expected["spec"], sort_keys=True).encode()).hexdigest()
    workspace(ctx, ns, mode, pvc, storage)
    if existing is None:
        kubectl(ctx, ns, "create", "-f", "-", data=json.dumps(expected))
        existing = get_job(ctx, ns, RECHECK)
    require(existing and probe_spec_matches(expected, existing) and all(existing["metadata"].get("annotations", {}).get(k) == v for k, v in annotations.items()), "Upgrade verification differs from saved checkpoint")
    uid = existing["metadata"]["uid"]
    deadline = time.monotonic() + 330
    while time.monotonic() < deadline:
        workspace(ctx, ns, mode, pvc, storage)
        original = get_job(ctx, ns, GPU)
        current = get_job(ctx, ns, RECHECK)
        require(original and original["metadata"]["uid"] == gpu["metadata"]["uid"] and current and current["metadata"]["uid"] == uid, "Verification removed during recovery")
        state = job_state(current)
        require(state != "failed", "Updated GPU verification failed; existing model storage retained")
        if state == "complete":
            probe_valid(current, image, memory)
            kubectl(ctx, ns, "delete", "job", RECHECK, "--cascade=foreground", "--wait=true", "--timeout=20s")
            workspace(ctx, ns, mode, pvc, storage)
            return
        time.sleep(2)
    raise CheckpointError("Updated GPU verification still pending; resume the existing workspace")


def recover(ctx, ns, mode, pvc, storage, image, memory, manifest=None):
    workspace(ctx, ns, mode, pvc, storage)
    gpu, stage = get_job(ctx, ns, GPU), get_job(ctx, ns, STAGE)
    require(gpu or stage, "GPU/model checkpoint missing; no automatic recreation")
    if gpu:
        probe_valid(gpu, image, memory)
    if manifest:
        revalidate(ctx, ns, mode, pvc, storage, image, memory, gpu, stage, manifest)
    else:
        inventory(ctx, ns, (gpu, stage))
    if stage:
        check_gpu_fence(stage, gpu)
        require(job_state(stage) != "failed", "Model staging failed or is being deleted")
    print("Resuming the existing workspace; verified checkpoints will be reused.")


def check_gpu_fence(stage, gpu):
    uid = stage["metadata"].get("annotations", {}).get("tunnelbun.io/gpu-checkpoint")
    if uid:
        require(gpu and gpu["metadata"]["uid"] == uid and job_state(gpu) == "complete",
                "Original GPU checkpoint missing (possibly cancelled)")


def stage(ctx, ns, image, memory, manifest):
    # Normalize the locally generated, fixed manifest, never controller-provided
    # executable content. The server's existing Job is validated before reuse.
    expected = json.loads(kubectl(ctx, ns, "create", "--dry-run=client", "-f", "-", "-o", "json", data=manifest))
    require(expected["kind"] == "Job" and expected["metadata"]["name"] == STAGE,
            "Invalid model staging manifest")
    gpu, existing = get_job(ctx, ns, GPU), get_job(ctx, ns, STAGE)
    if gpu:
        probe_valid(gpu, image, memory)
    inventory(ctx, ns, (gpu, existing))
    if existing:
        check_gpu_fence(existing, gpu)
        stage_matches(expected, existing)
        print("Continuing the existing model staging Job.")
        return
    require(gpu is not None, "GPU checkpoint missing (possibly cancelled)")
    expected.setdefault("metadata", {}).setdefault("annotations", {})["tunnelbun.io/gpu-checkpoint"] = gpu["metadata"]["uid"]
    kubectl(ctx, ns, "create", "-f", "-", data=json.dumps(expected))
    # Preserve GPU checkpoint until stage is durably created. A concurrent stop
    # which deleted the GPU Job must prevent activation.
    current = get_job(ctx, ns, GPU)
    require(current and current["metadata"]["uid"] == gpu["metadata"]["uid"]
            and job_state(current) == "complete", "GPU checkpoint removed during staging; stop requested")
    print("Model staging Job created.")


def fence(ctx, ns, stage_uid):
    current = get_job(ctx, ns, STAGE)
    require(current and current["metadata"]["uid"] == stage_uid and job_state(current) == "complete",
            "Original model staging checkpoint missing or incomplete")
    check_gpu_fence(current, get_job(ctx, ns, GPU))


def main(args):
    action, *rest = args
    if action == "job-state":
        print(job_state(json.load(sys.stdin)))
    elif action == "lock-path":
        print(lock_path(*rest))
    elif action == "recover":
        recover(*rest, manifest=sys.stdin.read())
    elif action == "stage":
        stage(*rest, sys.stdin.read())
    elif action == "fence":
        fence(*rest)
    else:
        raise CheckpointError("Invalid checkpoint action")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
        # Only our fixed validation messages; no cluster response or manifest data.
        print(str(exc) if isinstance(exc, CheckpointError)
              else "Could not verify the local AI checkpoint; no further activation.", file=sys.stderr)
        sys.exit(1)
