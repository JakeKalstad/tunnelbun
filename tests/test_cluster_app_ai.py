"""Offline coverage of the tightly scoped AI connector protocol."""
import unittest
from test_cluster_apps import apps, CONFIG

ai = apps.ai


class API:
    def __init__(self):
        self.objects = {}
        self.calls = []

    def request(self, method, path, body=None, content_type="application/json"):
        self.calls.append((method, path, body, content_type))
        if method == "GET":
            if path not in self.objects:
                raise apps.APIError(404)
            return self.objects[path]
        return {}


class AILifecycleTests(unittest.TestCase):
    def test_scope_and_status(self):
        api = API()
        namespace = "ai-test"
        watched = ai.names([namespace], CONFIG)
        self.assertEqual(ai.status(api, namespace)["phase"], "empty")
        stage = ai.path(namespace, "jobs", ai.JOBS[1])
        api.objects[stage] = {"status": {"active": 1}, "metadata": {"uid": "u", "resourceVersion": "1"}}
        self.assertEqual(ai.status(api, namespace)["phase"], "download")
        job = {"id": "a" * 43, "namespace": namespace, "action": "stop"}
        ai.execute(api, job, watched)
        deletes = [x for x in api.calls if x[0] == "DELETE"]
        self.assertEqual(len(deletes), 1)
        self.assertEqual(deletes[0][2]["preconditions"], {"uid": "u", "resourceVersion": "1"})
        with self.assertRaises(ValueError):
            ai.execute(api, dict(job, namespace="different"), watched)
        with self.assertRaises(ValueError):
            ai.names(["kube-system"], CONFIG)
        with self.assertRaises(ValueError):
            ai.names([CONFIG["namespace"]], CONFIG)

    def test_completed_preflight_and_stage_do_not_mask_progress(self):
        api = API()
        ns = "ai-test"
        done = {"status": {"conditions": [{"type": "Complete", "status": "True"}]}}
        api.objects[ai.path(ns, "jobs", ai.JOBS[0])] = done
        self.assertEqual(ai.status(api, ns)["phase"], "gpu_complete")
        api.objects[ai.path(ns, "jobs", ai.JOBS[1])] = {"status": {"active": 1}}
        self.assertEqual(ai.status(api, ns)["phase"], "download")
        api.objects[ai.path(ns, "jobs", ai.JOBS[1])] = done
        self.assertEqual(ai.status(api, ns)["phase"], "download_complete")
        api.objects[ai.path(ns, "jobs", ai.JOBS[2])] = {"status": {"ready": 1}}
        self.assertEqual(ai.status(api, ns)["phase"], "ready")

    def test_failed_or_deleting_gpu_is_not_a_checkpoint(self):
        api = API()
        ns = "ai-test"
        endpoint = ai.path(ns, "jobs", ai.JOBS[0])
        done = {"type": "Complete", "status": "True"}
        api.objects[endpoint] = {"status": {"conditions": [done, {"type": "FailureTarget", "status": "True"}]}}
        self.assertEqual(ai.status(api, ns)["phase"], "failed")
        api.objects[endpoint] = {"metadata": {"deletionTimestamp": "now"}, "status": {"conditions": [done]}}
        self.assertEqual(ai.status(api, ns)["phase"], "failed")

    def test_standard_resume_is_only_scale(self):
        api = API()
        namespace = "ai-test"
        for name in ai.DEPLOYS:
            endpoint = ai.path(namespace, "deployments", name)
            api.objects[endpoint] = {"spec": {"replicas": 0}, "metadata": {"uid": name}}
            api.objects[endpoint + "/scale"] = {"metadata": {"uid": name, "resourceVersion": "4"}}
        self.assertEqual(ai.status(api, namespace)["phase"], "paused")
        ai.execute(api, {"id": "b" * 43, "namespace": namespace, "action": "resume"}, [namespace])
        mutations = [x for x in api.calls if x[0] != "GET"]
        self.assertEqual(len(mutations), 2)
        self.assertTrue(all(x[0] == "PATCH" and x[1].endswith("/scale") for x in mutations))
        self.assertTrue(all(x[2]["metadata"]["resourceVersion"] == "4" for x in mutations))

    def test_only_official_pipkin_image_is_reported(self):
        api = API()
        ns = "ai-test"
        image = "ghcr.io/jakekalstad/pipkin@sha256:" + "a" * 64
        pod = {"spec": {"template": {"spec": {"containers": [
            {"name": "pipkin", "image": image, "env": [{"name": "SECRET", "value": "private"}]}
        ]}}}}
        api.objects[ai.path(ns, "deployments", "tunnelbun-pipkin")] = pod
        self.assertEqual(ai.status(api, ns)["pipkin_image"], image)
        self.assertNotIn("private", str(ai.status(api, ns)))
        pod["spec"]["template"]["spec"]["containers"][0]["image"] = "ghcr.io/private/pipkin@sha256:" + "b" * 64
        self.assertNotIn("pipkin_image", ai.status(api, ns))

    def test_zdr_no_resume(self):
        api = API()
        namespace = "ai-test"
        api.objects[ai.path(namespace, "jobs", ai.JOBS[2])] = {"status": {"ready": 1}}
        self.assertEqual(ai.status(api, namespace), {"namespace": namespace, "phase": "ready", "mode": "zdr"})
        with self.assertRaises(ValueError):
            ai.execute(api, {"id": "b" * 43, "namespace": namespace, "action": "resume"}, [namespace])
        self.assertTrue(all(c[0] == "GET" for c in api.calls))

    def test_legacy_role_running_session(self):
        class LegacyAPI(API):
            def request(self, method, path, body=None, content_type="application/json"):
                if path.endswith(ai.RECHECK):
                    raise apps.APIError(403)
                return super().request(method, path, body, content_type)
        api = LegacyAPI()
        ns = "ai-test"
        api.objects[ai.path(ns, "jobs", ai.SESSION)] = {"status": {"active": 1, "ready": 1}}
        self.assertEqual(ai.status(api, ns)["phase"], "ready")
        self.assertEqual(len(api.calls), 1)
        api.objects.clear()
        self.assertEqual(ai.status(api, ns)["phase"], "empty")

    def test_recheck_phase_and_permission_error(self):
        api = API()
        ns = "ai-test"
        api.objects[ai.path(ns, "jobs", ai.RECHECK)] = {"status": {"active": 1}}
        self.assertEqual(ai.status(api, ns)["phase"], "gpu")
        class DeniedAPI(API):
            def request(self, *args, **kwargs):
                raise apps.APIError(403)
        self.assertEqual(ai.status(DeniedAPI(), ns)["phase"], "permission_denied")
