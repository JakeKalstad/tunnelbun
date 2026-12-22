import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("storage", Path(__file__).resolve().parents[1] / "deploy/ai-workspace-storage.py")
storage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(storage)


def namespace(mode="standard"):
    return {"metadata": {"uid": "uid-original", "labels": {
        "tunnelbun.io/ai-managed": "true", "tunnelbun.io/ai-retention": mode,
        "pod-security.kubernetes.io/enforce": "restricted"}}}


def claim(uid="uid-original"):
    return {"metadata": {"name": storage.NAME, "annotations": {storage.OWNER: uid},
                         "labels": {"tunnelbun.io/pipkin-workspace": "true"}},
            "spec": {"accessModes": ["ReadWriteOnce"], "volumeMode": "Filesystem",
                     "resources": {"requests": {"storage": "5Gi"}}}}


class WorkspaceStorageTests(unittest.TestCase):
    def test_create_and_verify(self):
        with patch.object(storage, "k", side_effect=[json.dumps(namespace()), "", json.dumps(claim())]) as k:
            storage.ensure("ctx", "ns")
            manifest = json.loads(k.call_args.kwargs["data"])
            self.assertEqual(manifest["metadata"]["annotations"][storage.OWNER], "uid-original")
            self.assertEqual(manifest["spec"]["resources"]["requests"]["storage"], "5Gi")

    def test_reuse_only_owned(self):
        for uid, allowed in [("uid-original", True), ("other", False)]:
            with patch.object(storage, "k", side_effect=[json.dumps(namespace()), json.dumps(claim(uid))]) as k:
                if allowed:
                    storage.ensure("ctx", "ns")
                else:
                    with self.assertRaises(ValueError):
                        storage.ensure("ctx", "ns")
                self.assertEqual(k.call_count, 2)

    def test_zdr_never_creates(self):
        with patch.object(storage, "k", return_value=json.dumps(namespace("zdr"))) as k:
            with self.assertRaises(ValueError):
                storage.ensure("ctx", "ns")
            self.assertEqual(k.call_count, 1)

    def test_checkpoint_accepts_only_owned_standard_claim(self):
        cp_spec = importlib.util.spec_from_file_location("checkpoint", Path(__file__).resolve().parents[1] / "deploy/ai-checkpoint.py")
        cp = importlib.util.module_from_spec(cp_spec)
        cp_spec.loader.exec_module(cp)
        model = {"metadata": {"name": "models"}, "spec": {"resources": {
            "requests": {"storage": "20Gi"}}}, "status": {"phase": "Bound"}}
        for mode, uid, allowed in [("standard", "uid-original", True), ("standard", "wrong", False),
                                    ("zdr", "uid-original", False)]:
            with patch.object(cp, "read", side_effect=[namespace(mode), {"items": [model, claim(uid)]}]):
                if allowed:
                    cp.workspace("ctx", "ns", mode, "models", "20Gi")
                else:
                    with self.assertRaises(cp.CheckpointError):
                        cp.workspace("ctx", "ns", mode, "models", "20Gi")

    def test_invalid_claim(self):
        for key, value in [("accessModes", ["ReadWriteMany"]), ("dataSource", {"name": "unexpected"}),
                           ("volumeMode", "Block")]:
            c = claim()
            c["spec"][key] = value
            self.assertFalse(storage.valid_claim(c, "uid-original"))

if __name__ == "__main__":
    unittest.main()
