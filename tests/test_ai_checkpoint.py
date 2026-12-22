"""Regression of the real local checkpoint code, no GPU or cluster credentials."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("checkpoint", Path(__file__).resolve().parents[1] / "deploy/ai-checkpoint.py")
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)
IMAGE = "vllm/vllm-openai@sha256:" + "a" * 64
PROBE = '''import torch
assert torch.cuda.is_available(), "CUDA unavailable; check NVIDIA device plugin and drivers"
free, total = torch.cuda.mem_get_info()
print("GPU:", torch.cuda.get_device_name(0), "VRAM MiB:", total // (1024 * 1024), "free MiB:", free // (1024 * 1024))
assert free >= 4 * 1024**3, "Estimated weights and runtime exceed free GPU memory; choose a smaller or quantized model"
'''


def gpu():
    return {"kind": "Job", "metadata": {"name": cp.GPU, "uid": "gpu-uid"},
            "spec": {"template": {"spec": {"automountServiceAccountToken": False,
            "containers": [{"name": "gpu", "image": IMAGE, "command": ["python3", "-c"],
                            "args": [PROBE], "resources": {"limits": {"memory": "8Gi", "nvidia.com/gpu": "1"}}}]}}},
            "status": {"conditions": [{"type": "SuccessCriteriaMet", "status": "True"},
                                      {"type": "Complete", "status": "True"}]}}


def stage():
    return {"kind": "Job", "metadata": {"name": cp.STAGE, "uid": "stage-uid",
            "annotations": {"tunnelbun.io/gpu-checkpoint": "gpu-uid"}},
            "spec": {"template": {"spec": {"containers": [{"name": "stage", "image": IMAGE,
                "args": ["pinned model"], "securityContext": {"allowPrivilegeEscalation": False}}]}}}}


class CheckpointTests(unittest.TestCase):
    def test_real_gpu_success_with_canonical_memory(self):
        cp.probe_valid(gpu(), IMAGE, "8192Mi")
        changed = gpu()
        changed["spec"]["template"]["spec"]["containers"][0]["args"] = ["pass"]
        with self.assertRaises(cp.CheckpointError):
            cp.probe_valid(changed, IMAGE, "8192Mi")
        with self.assertRaises(cp.CheckpointError):
            cp.probe_valid(gpu(), IMAGE, "4096Mi")

    def test_ux15_runtime_probe(self):
        job = gpu()
        c = job["spec"]["template"]["spec"]["containers"][0]
        c["args"] = [PROBE.replace("import torch\n", 'import subprocess\nimport torch\nsubprocess.run(["vllm", "serve", "--help"], check=True, timeout=120, stdout=subprocess.DEVNULL)\n', 1)]
        cp.probe_valid(job, IMAGE, "8192Mi")
        c["args"][0] += "\nprint('unexpected')"
        with self.assertRaises(cp.CheckpointError):
            cp.probe_valid(job, IMAGE, "8192Mi")

    def test_upgrade_rechecks_legacy_without_replacing_original(self):
        old = gpu()
        current = copy.deepcopy(old)
        c = current["spec"]["template"]["spec"]["containers"][0]
        c["args"] = [PROBE.replace("import torch\n", 'import subprocess\nimport torch\nsubprocess.run(["vllm", "serve", "--help"], check=True, timeout=120, stdout=subprocess.DEVNULL)\n', 1).replace("free >= 4", "free >= 0")]
        objects = {cp.GPU: old, cp.STAGE: stage()}
        created = []
        def k(ctx, ns, *args, data=None):
            if "--dry-run=client" in args:
                return json.dumps(current)
            if args[:2] == ("create", "-f"):
                obj = json.loads(data)
                self.assertIn("free >= 4", obj["spec"]["template"]["spec"]["containers"][0]["args"][0])
                obj["metadata"]["uid"] = "recheck-uid"
                objects[cp.RECHECK] = obj
                created.append(obj)
                return ""
            if args[:3] == ("delete", "job", cp.RECHECK):
                del objects[cp.RECHECK]
                return ""
            raise AssertionError(args)
        with patch.object(cp, "workspace"), patch.object(cp, "inventory"), patch.object(cp, "get_job", side_effect=lambda ctx, ns, name: objects.get(name)), patch.object(cp, "kubectl", side_effect=k):
            cp.recover("ctx", "ns", "zdr", "models", "20Gi", IMAGE, "8192Mi", "manifest")
        self.assertEqual(len(created), 1)
        self.assertIs(objects[cp.GPU], old)
        self.assertEqual(objects[cp.STAGE]["metadata"]["annotations"]["tunnelbun.io/gpu-checkpoint"], "gpu-uid")
        self.assertNotIn(cp.RECHECK, objects)

    def test_checkpoint_creation_and_reuse(self):
        probe = gpu()
        staged = stage()
        objects = {cp.GPU: probe}
        creates = []
        def k(ctx, ns, *args, data=None):
            if "--dry-run=client" in args:
                return json.dumps(staged)
            if args[:2] == ("create", "-f"):
                actual = json.loads(data)
                self.assertEqual(actual["metadata"]["annotations"]["tunnelbun.io/gpu-checkpoint"], "gpu-uid")
                creates.append(actual)
                objects[cp.STAGE] = actual
                return ""
            raise AssertionError(args)
        with patch.object(cp, "get_job", side_effect=lambda ctx, ns, name: objects.get(name)), \
             patch.object(cp, "read", side_effect=lambda *args: {"items": list(objects.values())}), \
             patch.object(cp, "kubectl", side_effect=k):
            cp.stage("ctx", "ns", IMAGE, "8192Mi", "manifest")
            cp.stage("ctx", "ns", IMAGE, "8192Mi", "manifest")
            self.assertEqual(len(creates), 1)
            # Interrupted launch with completed model staging advances directly.
            objects[cp.STAGE]["status"] = {"conditions": [{"type": "Complete", "status": "True"}]}
            cp.stage("ctx", "ns", IMAGE, "8192Mi", "manifest")
            cp.fence("ctx", "ns", "stage-uid")
            del objects[cp.GPU]
            with self.assertRaises(cp.CheckpointError):
                cp.stage("ctx", "ns", IMAGE, "8192Mi", "manifest")
            with self.assertRaises(cp.CheckpointError):
                cp.fence("ctx", "ns", "stage-uid")
            self.assertEqual(len(creates), 1)

    def test_stage_only_legacy_and_wrong_manifest(self):
        staged = stage()
        del staged["metadata"]["annotations"]
        staged["status"] = {"conditions": [{"type": "Complete", "status": "True"}]}
        expected = copy.deepcopy(staged)
        with patch.object(cp, "get_job", side_effect=lambda ctx, ns, name: staged if name == cp.STAGE else None), \
             patch.object(cp, "read", return_value={"items": [staged]}), \
             patch.object(cp, "kubectl", return_value=json.dumps(expected)) as k:
            cp.stage("ctx", "ns", IMAGE, "8192Mi", "manifest")
            cp.fence("ctx", "ns", "stage-uid")
            self.assertEqual(k.call_count, 1)
            staged["spec"]["template"]["spec"]["containers"][0]["args"] = ["different model"]
            with self.assertRaises(cp.CheckpointError):
                cp.stage("ctx", "ns", IMAGE, "8192Mi", "manifest")

    def test_unexpected_resources_and_cancel(self):
        job = gpu()
        pod = {"kind": "Pod", "metadata": {"name": "p", "ownerReferences": [
            {"controller": True, "kind": "Job", "uid": "gpu-uid", "name": cp.GPU}]}}
        with patch.object(cp, "read", return_value={"items": [job, pod]}):
            cp.inventory("ctx", "ns", [job])
        with patch.object(cp, "read", return_value={"items": [job, pod, {"kind": "NetworkPolicy", "metadata": {"name": "other"}}]}):
            with self.assertRaises(cp.CheckpointError):
                cp.inventory("ctx", "ns", [job])
        with patch.object(cp, "read", return_value={"metadata": {"annotations": {"tunnelbun.io/ai-cancelled": "true"}}}):
            with self.assertRaises(cp.CheckpointError):
                cp.workspace("ctx", "ns", "zdr", "models", "20Gi")
