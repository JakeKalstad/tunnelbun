"""Offline coverage for guided creation and diagnostics."""
import unittest
import ssl
from test_cluster_apps import apps, CONFIG, definition, FakeAPI

class GuidedCreationTests(unittest.TestCase):
    def test_auto_credentials(self):
        c = dict(CONFIG, generate_credentials=True)
        spec = definition(image="postgres:17", secret="tb-demo-credentials", credential_mode="auto")
        fake = FakeAPI()
        apps.Cluster(c, fake).create({"name": "demo", "spec": spec})
        calls = [v for v in fake.calls if v[0] == "POST"]
        self.assertEqual(len(calls), 8)
        self.assertTrue(all("?dryRun=All" in v[1] for v in calls[:4]))
        self.assertNotIn("?", calls[4][1])
        self.assertEqual(calls[0][2], calls[4][2])
        secret = calls[4][2]
        self.assertGreater(len(secret["stringData"]["POSTGRES_PASSWORD"]), 32)
        self.assertNotEqual(secret["stringData"], apps.ux.generated_secret("tb-apps", spec, {})["stringData"])
        self.assertFalse(any(v[0] == "GET" and "/secrets" in v[1] for v in fake.calls))
        role = apps.ux.credential_objects("tb-apps")[0]
        self.assertEqual(role["rules"], [{"apiGroups":[""],"resources":["secrets"],"verbs":["create"]}])
        with self.assertRaises(ValueError):
            apps.Cluster(CONFIG, FakeAPI()).create({"name":"demo","spec":spec})
        with self.assertRaises(ValueError):
            apps.validate_spec(dict(spec, image="other/postgres:17"))

    def test_no_default_storage(self):
        class NoStorage(FakeAPI):
            def request(self, method, path, body=None, content_type="application/json"):
                result = super().request(method, path, body, content_type)
                if method == "POST" and "persistentvolumeclaims" in path:
                    return {"kind":"PersistentVolumeClaim","spec":{}}
                return result
        fake = NoStorage()
        with self.assertRaises(apps.ux.DiagnosticError) as exc:
            apps.Cluster(CONFIG, fake).create({"name":"demo","spec":definition()})
        self.assertEqual(apps.ux.error_code(exc.exception),"storage")
        self.assertTrue(all("?dryRun=All" in v[1] for v in fake.calls if v[0]=="POST"))

    def test_diagnostic_is_safe(self):
        self.assertEqual(apps.ux.error_code(apps.APIError(401)), "auth")
        self.assertEqual(apps.ux.error_code(ssl.SSLError("private")), "tls")
        self.assertEqual(apps.ux.error_code(TimeoutError()), "timeout")
        d = apps.ux.diagnostic(dict(admin_context="kind-dev", api="https://127.0.0.1:6443", api_token="secret"), "auth")
        self.assertNotIn("secret", str(d))
        self.assertEqual(d["expiry"],0)
