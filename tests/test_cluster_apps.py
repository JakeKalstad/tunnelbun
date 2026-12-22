"""Offline tests for the namespace-scoped application connector."""
import copy
import importlib.util
import pathlib
import unittest
from unittest.mock import patch
import tempfile

spec = importlib.util.spec_from_file_location("cluster_apps", pathlib.Path(__file__).resolve().parents[1] / "deploy/cluster-apps.py")
apps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(apps)

CONFIG = {"id": "A" * 43, "namespace": "tb-apps"}
JOB_ID = "B" * 43


def definition(preset="postgres", **overrides):
    port, uid, volume = apps.PRESETS[preset] or (8080, 1000, "")
    s = dict(name="demo", preset=preset, image="example/app:1", port=port,
             replicas=1, cpu_milli=500, memory_mib=512, storage_gib=10 if volume else 0,
             gpu=0, uid=uid, secret="credentials" if preset in apps.REQUIRED else "",
             env={}, command=None, args=None)
    s.update(overrides)
    return s


class FakeAPI:
    def __init__(self, resources=()):
        self.calls = []
        self.resources = {o["kind"]: o for o in resources}

    def request(self, method, path, body=None, content_type="application/json"):
        self.calls.append((method, path, body, content_type))
        kind = ("Deployment" if "/deployments" in path else "Service" if "/services" in path
                else "PersistentVolumeClaim")
        obj = self.resources.get(kind)
        if method == "GET":
            if "?" in path:
                return {"items": [copy.deepcopy(obj)] if obj else []}
            if obj is None:
                raise apps.APIError(404)
            return copy.deepcopy(obj)
        return {}


class ConnectorSelectionTests(unittest.TestCase):
    def test_exact_identity_and_ambiguous_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy = root / "cluster-apps.json"
            second = root / ("cluster-" + "B" * 43 + ".json")
            legacy.touch()
            second.touch()
            configs = {legacy: {"id": "A" * 43, "admin_context": "kind"},
                       second: {"id": "B" * 43, "admin_context": "gpu"}}
            with patch.object(apps, "DEFAULT", legacy), patch.object(apps, "read_config", side_effect=configs.__getitem__):
                self.assertEqual(apps.resolve_config(connector_id="B" * 43), second)
                self.assertEqual(apps.resolve_config(context="kind"), legacy)
                with self.assertRaisesRegex(apps.SetupError, "Multiple"):
                    apps.resolve_config()
                with self.assertRaisesRegex(apps.SetupError, "different connector"):
                    apps.resolve_config(legacy, "B" * 43)
                self.assertIsNone(apps.resolve_config(connector_id="C" * 43, required=False))

    def test_suggest_namespace_checks_control_namespace_too(self):
        existing = {"tb-apps", "tb-apps-2-control"}
        with patch.object(apps, "kubectl", side_effect=lambda context, *args: b"namespace" if args[2] in existing else b""):
            self.assertEqual(apps.available_namespace("gpu"), "tb-apps-3")


class GuidedSetupTests(unittest.TestCase):
    def test_progress_is_fixed_and_does_not_poll(self):
        api = FakeAPI()
        reporter = apps.SetupProgress(api, 'A'*43)
        reporter.update("authorize", required=True)
        reporter.update("namespace")
        reporter.update("policy", "failed")
        self.assertEqual([call[1] for call in api.calls],
                         ["/api/v1/cluster-connectors/"+('A'*43)+"/setup"]*3)
        self.assertEqual([call[2] for call in api.calls],
                         [{'phase':'authorize','status':'running'},
                          {'phase':'namespace','status':'running'},
                          {'phase':'policy','status':'failed'}])

    def test_guided_defaults_and_authentication_before_mutation(self):
        # A first-time local connection needs only the verified CA path, hidden
        # registration token and exact namespace approval. No preflight poll
        # must bind the controller to a namespace that does not yet exist.
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ca = root / 'ca.crt'
            ca.write_text('placeholder')
            config = root / 'new.json'
            contexts = [SimpleNamespace(stdout='kind-dev\n',returncode=0),
                        SimpleNamespace(stdout='kind-dev\n',returncode=0)]
            api = FakeAPI()
            calls = []
            def finish(path, c, gpu, guided, progress):
                calls.append((path, c, gpu, guided))
                self.assertEqual(api.calls[0][2], {'phase':'authorize','status':'running'})
            with patch.object(apps, 'resolve_config', return_value=None), \
                    patch.object(apps.subprocess, 'run', side_effect=contexts), \
                    patch.object(apps, 'record_cluster_uid'), \
                    patch.object(apps, 'cluster_details', return_value=('https://127.0.0.1:6443','LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t')), \
                    patch.object(apps, 'available_namespace', return_value='tb-apps-2'), \
                    patch.object(apps, 'namespace_available', return_value=True), \
                    patch.object(apps, 'Client', return_value=api), \
                    patch.object(apps, 'complete_setup', side_effect=finish), \
                    patch.object(apps.getpass, 'getpass', return_value='B'*43), \
                    patch.object(pathlib.Path, 'is_file', autospec=True, side_effect=lambda p: p == ca), \
                    patch('builtins.input', side_effect=[str(ca), 'tb-apps-2']) as prompt, \
                    patch.dict(apps.os.environ, {'KUBECONFIG':''}):
                self.assertEqual(apps.setup(config, 'kind-dev', '', True, 'A'*43, 'https://controller.local', True), config)
            self.assertEqual(prompt.call_count, 2)
            self.assertEqual(calls[0][1]['namespace'], 'tb-apps-2')
            self.assertEqual(calls[0][1]['cluster'], 'kind-dev')
            self.assertTrue(calls[0][2])
            self.assertTrue(calls[0][3])
            self.assertNotIn('B'*43, str(api.calls))

    def test_browser_setup_never_prompts_and_authenticates_before_mutation(self):
        # A first-time local connection needs only the verified CA path, hidden
        # registration token and exact namespace approval. No preflight poll
        # must bind the controller to a namespace that does not yet exist.
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ca = root / 'ca.crt'
            ca.write_text('placeholder')
            config = root / 'new.json'
            contexts = [SimpleNamespace(stdout='kind-dev\n',returncode=0),
                        SimpleNamespace(stdout='kind-dev\n',returncode=0)]
            api = FakeAPI()
            calls = []
            def finish(path, c, gpu, guided, progress, *, receipt=None):
                self.assertRegex(receipt,r"^[a-f0-9]{64}$")
                calls.append((path, c, gpu, guided))
                self.assertEqual(api.calls[0][2], {'phase':'authorize','status':'running'})
            with patch.object(apps, 'resolve_config', return_value=None), \
                    patch.object(apps.subprocess, 'run', side_effect=contexts), \
                    patch.object(apps, 'record_cluster_uid'), \
                    patch.object(apps, 'cluster_details', return_value=('https://127.0.0.1:6443','LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t')), \
                    patch.object(apps, 'available_namespace', return_value='tb-apps-2'), \
                    patch.object(apps, 'namespace_available', return_value=True), \
                    patch.object(apps, 'Client', return_value=api), \
                    patch.object(apps, 'complete_setup', side_effect=finish), \
                    patch.object(apps.getpass, 'getpass', side_effect=AssertionError('hidden prompt')), \
                    patch.object(pathlib.Path, 'is_file', autospec=True, side_effect=lambda p: p == ca), \
                    patch('builtins.input', side_effect=AssertionError('interactive prompt')) as prompt, \
                    patch.dict(apps.os.environ, {'KUBECONFIG':''}):
                self.assertEqual(apps.setup(config, 'kind-dev', '', True, 'A'*43, 'https://controller.local', True, browser_token='B'*43, browser_ca=str(ca)), config)
            prompt.assert_not_called()
            self.assertEqual(calls[0][1]['namespace'], 'tb-' + apps.hashlib.sha256(('A'*43).encode()).hexdigest()[:24])
            self.assertEqual(calls[0][1]['cluster'], 'kind-dev')
            self.assertTrue(calls[0][2])
            self.assertTrue(calls[0][3])
            self.assertNotIn('B'*43, str(api.calls))

    def test_setup_auth_failure_aborts_before_creation(self):
        class Denied:
            def request(self, *args, **kwargs):
                raise apps.APIError(403)
        reporter = apps.SetupProgress(Denied(), 'A'*43)
        with self.assertRaises(apps.APIError):
            reporter.update('authorize', required=True)

    def test_complete_setup_refuses_existing_namespaces(self):
        progress = apps.SetupProgress(FakeAPI(), 'A'*43)
        with patch.object(apps, 'namespace_available', return_value=False), patch.object(apps, 'kubectl') as kubectl:
            with self.assertRaisesRegex(apps.SetupError, 'Existing namespace refused'):
                apps.complete_setup(pathlib.Path('unused'), {'admin_context':'kind-dev','namespace':'tb-apps'}, False, True, progress)
            kubectl.assert_not_called()



class ApplicationTests(unittest.TestCase):
    def test_catalogue_manifests(self):
        for preset in apps.PRESETS:
            with self.subTest(preset=preset):
                objects = apps.manifest(CONFIG, definition(preset))
                deploy = objects[-1]
                service = objects[-2]
                pod = deploy["spec"]["template"]["spec"]
                container = pod["containers"][0]
                self.assertEqual(service["spec"]["type"], "ClusterIP")
                self.assertNotIn("externalIPs", service["spec"])
                self.assertNotIn("hostPort", container["ports"][0])
                self.assertFalse(pod["automountServiceAccountToken"])
                self.assertTrue(pod["securityContext"]["runAsNonRoot"])
                self.assertFalse(container["securityContext"]["allowPrivilegeEscalation"])
                self.assertEqual(container["securityContext"]["capabilities"]["drop"], ["ALL"])
                self.assertEqual(deploy["metadata"]["namespace"], CONFIG["namespace"])
                for key in apps.REQUIRED.get(preset, []):
                    self.assertIn({"name": key, "valueFrom": {"secretKeyRef": {"name": "credentials", "key": key}}}, container["env"])

    def test_custom_validation(self):
        for invalid in ({"image": "example/app"}, {"uid": 0}, {"name": "../x"},
                        {"port": 65536}, {"replicas": 2, "storage_gib": 1},
                        {"env": {"API_TOKEN": "secret"}}, {"args": "shell script"},
                        {"gpu": 5}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                apps.manifest(CONFIG, definition("custom", **invalid))
        pod = apps.manifest(CONFIG, definition("custom", gpu=1, command=["/app"], args=["--port", "8080"]))[-1]["spec"]["template"]["spec"]
        self.assertEqual(pod["containers"][0]["resources"]["limits"]["nvidia.com/gpu"], "1")

    def test_scoped_rbac(self):
        objects = apps.bootstrap_objects(CONFIG["namespace"])
        role = next(o for o in objects if o["kind"] == "Role")
        self.assertEqual(role["metadata"]["namespace"], CONFIG["namespace"])
        for r in role["rules"]:
            self.assertNotIn("*", r["resources"])
            self.assertNotIn("secrets", r["resources"])
            self.assertNotIn("pods", r["resources"])
            if "persistentvolumeclaims" in r["resources"]:
                self.assertNotIn("delete", r["verbs"])
        self.assertFalse(any(o["kind"] == "ClusterRole" for o in objects))
        sa = next(o for o in objects if o["kind"] == "ServiceAccount")
        self.assertNotEqual(sa["metadata"]["namespace"], CONFIG["namespace"])
        ns = objects[0]
        self.assertEqual(ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"], "restricted")

    def test_create_dryrun_then_apply(self):
        fake = FakeAPI()
        c = apps.Cluster(CONFIG, fake)
        c.execute({"id": JOB_ID, "action": "create", "name": "demo", "spec": definition()})
        posts = [x for x in fake.calls if x[0] == "POST"]
        self.assertEqual(len(posts), 6)
        self.assertTrue(all("?dryRun=All" in x[1] for x in posts[:3]))
        self.assertTrue(all("?" not in x[1] for x in posts[3:]))
        fake = FakeAPI(apps.manifest(CONFIG, definition()))
        with self.assertRaises(ValueError):
            apps.Cluster(CONFIG, fake).create({"name": "demo", "spec": definition()})
        self.assertTrue(all(x[0] == "GET" for x in fake.calls))

    def test_inventory_and_lifecycle(self):
        resources = apps.manifest(CONFIG, definition())
        for resource in resources:
            resource["metadata"].update(uid="abc-123", resourceVersion="13", generation=3)
        deploy = resources[-1]
        deploy["status"] = {"readyReplicas": 1, "observedGeneration": 2}
        fake = FakeAPI(resources)
        c = apps.Cluster(CONFIG, fake)
        self.assertEqual(c.inventory()[0]["ready"], 0)
        deploy["status"]["observedGeneration"] = 3
        self.assertEqual(c.inventory()[0]["ready"], 1)
        self.assertTrue(c.inventory()[0]["service"])
        job = {"id": JOB_ID, "action": "scale", "name": "demo", "uid": "abc-123", "replicas": 0}
        c.execute(job)
        patches = [v for v in fake.calls if v[0] == "PATCH"]
        self.assertEqual(len(patches), 2)
        self.assertEqual(patches[0][2][0]["path"], "/metadata/uid")
        self.assertEqual(patches[1][2][-1]["value"], 0)
        with self.assertRaises(ValueError):
            c.execute(dict(job, uid="different"))
        with self.assertRaises(ValueError):
            c.execute(dict(job, replicas=2))
        c.execute(dict(job, action="delete"))
        deletes = [v for v in fake.calls if v[0] == "DELETE"]
        self.assertEqual(len(deletes), 2)
        self.assertTrue(all("persistentvolumeclaims" not in v[1] for v in deletes))
        self.assertTrue(all(v[2]["preconditions"]["uid"] == "abc-123" for v in deletes))


if __name__ == "__main__":
    unittest.main()
