"""Offline GPU onboarding regression tests. No Docker, apt, kubectl or sudo is invoked."""
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
import tempfile
from unittest.mock import patch
from test_cluster_apps import apps

gpu = apps.gpu
spec = importlib.util.spec_from_file_location("gpu_setup", Path(__file__).resolve().parent.parent / "deploy/gpu-setup.py")
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)


def node(gpus, ready=True, cordoned=False):
    return {"metadata":{"name":"secret-host","labels":{"secret":"value"}},
            "spec":{"unschedulable":cordoned},
            "status":{"allocatable":{"nvidia.com/gpu":str(gpus)},
                      "conditions":[{"type":"Ready","status":"True" if ready else "False"}]}}


class GPUSetupTests(unittest.TestCase):
    def test_only_aggregate_ready_resources(self):
        summary = gpu.node_summary([node(2), node(1, cordoned=True), node(3, ready=False), node(0)])
        self.assertEqual(summary, {"state":"reported","total":6,"ready":2,"nodes":1})
        self.assertNotIn("secret", json.dumps(summary))
        with self.assertRaises(ValueError):
            gpu.node_summary([node(-1)])

    def test_denied_and_partial_inventory_unknown(self):
        class API:
            def request(self, method, path):
                self.method, self.path = method, path
                raise apps.APIError(403)
        api = API()
        self.assertEqual(gpu.inventory(api), {"state":"permission"})
        self.assertEqual((api.method, api.path), ("GET","/api/v1/nodes?limit=256"))
        with patch.object(api,"request",return_value={"metadata":{"continue":"next"},"items":[node(2)]}):
            self.assertEqual(gpu.inventory(api), {"state":"unavailable"})

    def test_role_is_only_node_list(self):
        role,binding = gpu.inventory_objects("tb-apps")
        self.assertEqual(role["rules"], [{"apiGroups":[""],"resources":["nodes"],"verbs":["list"]}])
        self.assertEqual(binding["subjects"], [{"kind":"ServiceAccount","name":"connector","namespace":"tb-apps-control"}])
        self.assertEqual(binding["roleRef"]["name"], role["metadata"]["name"])
        with self.assertRaises(ValueError):
            gpu.inventory_objects("kube-system")

    def test_wrong_endpoint_refuses_before_permission(self):
        config = {"clusters":[{"cluster":{"server":"https://127.0.0.1:6444"}}]}
        with patch.object(setup,"require"), patch.object(setup,"kubectl",return_value=SimpleNamespace(stdout=json.dumps(config))) as k:
            with self.assertRaises(setup.SetupError):
                setup.enable_reporting("kind-ingest-dev","https://127.0.0.1:6443","tb-apps")
            self.assertEqual(k.call_count,1)
            self.assertIn("config",k.call_args.args)

    def test_tls_disabled_refused(self):
        config = {"clusters":[{"cluster":{"server":"https://127.0.0.1:6443","insecure-skip-tls-verify":True}}]}
        with patch.object(setup,"require"), patch.object(setup,"kubectl",return_value=SimpleNamespace(stdout=json.dumps(config))):
            with self.assertRaises(setup.SetupError):
                setup.endpoint("test",loopback=True)

    def test_readiness_permission_declined_no_mutation(self):
        with patch.object(setup,"endpoint"), patch.object(setup,"kubectl",return_value=SimpleNamespace(stdout="")) as k, patch("builtins.input",return_value="no"):
            with self.assertRaises(setup.SetupError):
                setup.enable_reporting("kind-dev","https://127.0.0.1:6443","tb-apps")
            self.assertEqual(k.call_count,1)
            self.assertIn("get",k.call_args.args)
            self.assertNotIn("create",k.call_args.args)

    def test_host_ready_no_install(self):
        with patch.object(setup,"host_gpu",return_value=True), patch.object(setup,"local_docker"), patch.object(setup,"docker_gpu",return_value=True), patch.object(setup,"run") as r:
            setup.prepare_host()
            r.assert_not_called()

    def test_browser_host_check_never_invokes_sudo(self):
        with patch.object(setup,"host_gpu",return_value=True), patch.object(setup,"local_docker"), patch.object(setup,"docker_gpu",return_value=False), patch.object(setup,"run") as r, patch.object(setup,"confirm") as confirm:
            with self.assertRaises(setup.SetupError):
                setup.prepare_host(check_only=True)
            r.assert_not_called()
            confirm.assert_not_called()

    def test_wrong_name_refused(self):
        with patch.object(setup,"run") as r:
            with self.assertRaises(setup.SetupError):
                setup.create("bad;rm")
            r.assert_not_called()

    def test_existing_profile_guard(self):
        with patch.object(setup,"require"), patch.object(setup,"local_docker"), patch.object(setup,"run",return_value=SimpleNamespace(stdout="ai-lab\n")) as r, patch.object(setup,"prepare_host") as prep:
            with self.assertRaises(setup.SetupError):
                setup.create("ai-lab")
            prep.assert_not_called()
            self.assertEqual(r.call_count,1)

    def test_new_cluster_isolated_and_gpu_ready(self):
        calls = []
        def run(args, **kw):
            calls.append((args, kw))
            if args[:2] == ["docker", "ps"]:
                return SimpleNamespace(stdout="kind-ingest-dev-control-plane\n")
            if args[1:3] == ["profile", "list"]:
                return SimpleNamespace(returncode=1, stdout="", stderr="Exiting due to MK_USAGE_NO_PROFILE: No minikube profile was found.")
            if args[1:3] == ["start", "--help"]:
                return SimpleNamespace(stdout="--gpus --listen-address --container-runtime --cni --keep-context")
            if args[:2] == ["docker", "inspect"]:
                return SimpleNamespace(stdout=('a'*64 if args[3] == "{{.Id}}" else '{"8443/tcp":[{"HostIp":"127.0.0.1"}]}'))
            return SimpleNamespace(stdout="")
        with tempfile.TemporaryDirectory() as tmp, patch.object(Path,"home",return_value=Path(tmp)), patch.object(setup,"require"), patch.object(setup,"local_docker"), patch.object(setup,"bpf_hardened",return_value=False), patch.object(setup,"prepare_host"), patch.object(setup,"install_minikube",return_value="minikube"), patch.object(setup,"run",side_effect=run), patch.object(setup,"confirm"), patch.object(setup,"endpoint") as endpoint, patch.object(setup,"cluster_status",return_value={"state":"reported","total":1,"ready":1,"nodes":1}), patch.object(setup.os,"sysconf",side_effect=lambda k: 4096 if k=="SC_PAGE_SIZE" else 8*1024*1024):
            setup.create("ai-lab")
            config = Path(tmp)/".kube/tunnelbun-ai-lab.config"
            self.assertEqual(config.stat().st_mode & 0o777, 0o600)
            self.assertEqual(config.with_suffix('.owned').read_text().strip(), 'a'*64)
            self.assertEqual(config.with_suffix('.owned').stat().st_mode & 0o777, 0o600)
            start, kw = next((a,k) for a,k in calls if a[:2]==["minikube","start"] and "--help" not in a)
            for flag in ("--gpus=all","--listen-address=127.0.0.1","--keep-context","--cni=calico"):
                self.assertIn(flag,start)
            self.assertEqual(kw["env"]["KUBECONFIG"],str(config))
            endpoint.assert_called_once_with("ai-lab",env=kw["env"],loopback=True)
            with self.assertRaises(setup.SetupError):
                setup.create("ai-lab")
            self.assertFalse(any("delete" in a for a,k in calls))

    def test_repository_missing_source_is_resumed(self):
        with tempfile.TemporaryDirectory() as tmp:
            key, source = Path(tmp)/"key.gpg", Path(tmp)/"source.list"
            key.write_bytes(b"existing trusted key")
            with patch.object(setup,"trusted_apt_file",side_effect=lambda p:p.exists()), patch.object(setup,"key_fingerprints",return_value=["A"*40]), patch.object(setup,"run") as run:
                setup.ensure_nvidia_repository(key,source)
            installs = [c.args[0] for c in run.call_args_list if c.args[0][:2]==["sudo","install"]]
            self.assertEqual(len(installs),1)
            self.assertEqual(installs[0][-1],str(source))
            self.assertEqual(key.read_bytes(),b"existing trusted key")

    def test_repository_missing_key_is_resumed(self):
        with tempfile.TemporaryDirectory() as tmp:
            key, source = Path(tmp)/"key.gpg", Path(tmp)/"source.list"
            expected = f"deb [signed-by={key}] {setup.NVIDIA_REPO}\n"
            source.write_text(expected)
            with patch.object(setup,"trusted_apt_file",side_effect=lambda p:p.exists()), patch.object(setup,"key_fingerprints",return_value=["A"*40]), patch.object(setup,"run") as run:
                setup.ensure_nvidia_repository(key,source)
            installs = [c.args[0] for c in run.call_args_list if c.args[0][:2]==["sudo","install"]]
            self.assertEqual(len(installs),1)
            self.assertEqual(installs[0][-1],str(key))
            self.assertEqual(source.read_text(),expected)

    def test_repository_unexpected_existing_configuration_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            key, source = Path(tmp)/"key.gpg", Path(tmp)/"source.list"
            source.write_text("deb https://untrusted.invalid stable main\n")
            with patch.object(setup,"trusted_apt_file",side_effect=lambda p:p.exists()), patch.object(setup,"run") as run:
                with self.assertRaises(setup.SetupError):
                    setup.ensure_nvidia_repository(key,source)
                run.assert_not_called()
            source.unlink()
            key.write_bytes(b"unrelated key")
            with patch.object(setup,"trusted_apt_file",side_effect=lambda p:p.exists()), patch.object(setup,"key_fingerprints",side_effect=[["A"*40],["B"*40]]), patch.object(setup,"run") as run:
                with self.assertRaises(setup.SetupError):
                    setup.ensure_nvidia_repository(key,source)
                self.assertFalse(any(c.args[0][0]=="sudo" for c in run.call_args_list))

    def test_repository_repaired_before_apt_update(self):
        with patch.object(setup,"host_gpu",return_value=True), patch.object(setup,"local_docker"), patch.object(setup,"docker_gpu",side_effect=[False,True]), patch.object(setup.shutil,"which",return_value=None), patch.object(setup,"require"), patch.object(setup,"confirm"), patch.object(Path,"is_file",return_value=True), patch.object(setup,"run") as run, patch.object(setup,"ensure_nvidia_repository") as ensure:
            from unittest.mock import Mock
            order = Mock()
            order.attach_mock(run,"run")
            order.attach_mock(ensure,"ensure")
            setup.prepare_host()
            self.assertEqual(order.mock_calls[0][0],"ensure")
            self.assertEqual(order.mock_calls[1].args[0],["sudo","apt-get","update"])

    def test_root_only_bpf_read(self):
        with patch.object(Path,"read_text",side_effect=PermissionError), patch.object(setup,"require"), patch.object(setup,"run",return_value=SimpleNamespace(stdout="0\n")) as r:
            self.assertFalse(setup.bpf_hardened())
            self.assertEqual(r.call_args.args[0],["sudo","sysctl","-n","net.core.bpf_jit_harden"])
            r.return_value.stdout="2\n"
            self.assertTrue(setup.bpf_hardened())

    def test_missing_connector_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(apps.SetupError,"configuration not found"):
                apps.read_config(Path(tmp)/"missing.json")

    def test_invalid_connector_config_does_not_echo_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"connector.json"
            path.write_text('{"secret":"do-not-print"}')
            path.chmod(0o600)
            with self.assertRaisesRegex(apps.SetupError,"configuration is invalid") as err:
                apps.read_config(path)
            self.assertNotIn("do-not-print",str(err.exception))
