import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

ROOT = Path(__file__).resolve().parents[1] / "deploy"
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/(name+".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

pair = load("provision_pair")
local = load("provision-local")
apps = load("cluster-apps")

class SecurePairTests(unittest.TestCase):
    def test_candidate_survives_restart_and_approval(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            scope = ("a"*43,"https://controller.local")
            unavailable = urllib.error.HTTPError(scope[1],403,"denied",{},None)
            with patch.object(pair,"request",side_effect=[unavailable,{"challenge":"b"*43}]) as req:
                value = pair.begin(directory,scope,"/verified.crt")
                token = value["token"]
                self.assertNotIn(token,str(req.call_args_list[-1]))
                self.assertEqual(pair.credential(directory,scope)["token"],token)
                self.assertEqual(pair.credential_path(directory,scope).stat().st_mode & 0o777,0o600)
            with patch.object(pair,"request",return_value={"paired":True}):
                self.assertTrue(pair.begin(directory,scope,"/verified.crt")["approved"])
            self.assertEqual(pair.credential(directory,scope)["token"],token)
            self.assertFalse(pair.credential(directory,("c"*43,scope[1])))

    def test_verified_ca_relocation_preserves_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            scope = ("a"*43, "https://controller.local")
            with patch.object(pair, "request", return_value={"paired": True}):
                old = pair.begin(directory, scope, "/old.crt")
                new = pair.begin(directory, scope, "/new.crt")
            self.assertEqual(old["token"], new["token"])
            self.assertEqual(pair.credential(directory, scope)["ca"], "/new.crt")

    def test_selection_persists_but_secret_not_in_job(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            scope = ("a"*43,"https://controller.local")
            app = local.Provisioner(directory)
            self.assertTrue(app.request("connect-cluster",scope,"kind-dev",True,"b"*43,"/verified.crt",mode="ai-cluster"))
            resumed = local.Provisioner(directory)
            self.assertEqual(resumed.default_pairing,scope)
            self.assertEqual(resumed.default_mode,"ai-cluster")
            self.assertEqual(resumed.draft["context"],"kind-dev")
            self.assertEqual(resumed.connection_scope,scope)
            self.assertEqual(resumed.job["status"],"interrupted")
            self.assertIsNone(resumed.payload)
            self.assertNotIn("b"*43,app.path.read_text())
            self.assertNotIn("b"*43,app.draft_path.read_text())

    def test_cancel_before_worker_launch(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = local.Provisioner(Path(tmp))
            cookie = "tb_local="+app.claim(app.bootstrap)
            self.assertTrue(app.request("prepare"))
            self.assertFalse(app.cancel("bad"))
            self.assertTrue(app.cancel(cookie))
            with patch.object(local.subprocess,"Popen") as proc:
                app.process()
                proc.assert_not_called()
            self.assertEqual(app.job["status"],"cancelled")

    def test_private_receipt_does_not_pollute_connector_discovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/("cluster-"+"a"*43+".json")
            c = {"id":"a"*43,"controller":"https://controller.local","admin_context":"kind-dev","namespace":"tb-abc","api":"https://127.0.0.1:6443","api_ca":"ca"}
            nonce = apps.setup_receipt(path,c,True)
            self.assertEqual(apps.setup_receipt(path,c,True),nonce)
            self.assertFalse(list(path.parent.glob("cluster-*.json")))
            self.assertNotIn("api_ca",apps.setup_receipt_path(path).read_text())
            with self.assertRaises(apps.SetupError):
                apps.setup_receipt(path,dict(c,admin_context="other"),True)

    def test_resume_refuses_unmarked_or_modified_resource(self):
        obj = apps.bootstrap_objects("tb-abc")[0]
        nonce = "f"*64
        metadata = dict(obj["metadata"], annotations={"tunnelbun.io/setup-receipt":nonce})
        matching = dict(obj,metadata=metadata)
        with patch.object(apps,"kubectl",return_value=json.dumps(matching).encode()) as k:
            apps.create_or_resume("kind-dev",obj,nonce)
            self.assertEqual(k.call_count,1)
        matching["metadata"]["annotations"] = {}
        with patch.object(apps,"kubectl",return_value=json.dumps(matching).encode()) as k:
            with self.assertRaises(apps.SetupError):
                apps.create_or_resume("kind-dev",obj,nonce)
            self.assertEqual(k.call_count,1)

    def test_resume_does_not_recreate_existing_role(self):
        obj = apps.bootstrap_objects("tb-abc")[-2]
        nonce = "a"*64
        original = dict(obj,metadata=dict(obj["metadata"],annotations={"tunnelbun.io/setup-receipt":nonce}))
        with patch.object(apps,"kubectl",return_value=json.dumps(original).encode()) as k:
            apps.create_or_resume("kind-dev",obj,nonce)
            self.assertEqual(k.call_count,1)
        original["rules"] = [{"verbs":["*"],"resources":["*"],"apiGroups":["*"]}]
        with patch.object(apps,"kubectl",return_value=json.dumps(original).encode()) as k:
            with self.assertRaises(apps.SetupError):
                apps.create_or_resume("kind-dev",obj,nonce)
            self.assertEqual(k.call_count,1)

if __name__ == "__main__":
    unittest.main()
