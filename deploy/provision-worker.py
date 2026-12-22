#!/usr/bin/env python3
"""Fixed local setup operations. Private JSON on stdin, fixed exit codes only.

Not an RPC server. It runs as the already authorised local management user.
No shell, sudo, controller-supplied commands or arbitrary Kubernetes objects.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
PROFILE = "tunnelbun-gpu"
ID = re.compile(r"[A-Za-z0-9_-]{43}\Z")
HARDWARE_ACTIONS = frozenset(("create", "recover", "verify", "prepare"))
CONNECT_ACTIONS = frozenset(("connect", "connect-cluster", "check", "repair", "stop", "reporting", "credentials"))
# Fixed messages shared with the browser helper. No arbitrary exception/output text.
RESULTS = {
    0: "Completed. Refresh the controller to check live readiness.",
    1: "The operation could not complete. Review the dashboard setup stage and local cluster prerequisites; no existing resources were adopted or deleted.",
    2: "The setup request was invalid or the selection changed. Choose an available option and retry.",
    3: "Host graphics preparation or workspace creation did not complete. Existing workspaces are kept. Refresh setup to detect an existing workspace or check host graphics support.",
    4: "This registration has no saved connector on this machine. Complete secure pairing and approve the connection (choose a Kubernetes context only for an existing cluster).",
    5: "The controller registration or HTTPS verification failed. Check its address, public CA and exact registration token.",
    6: "The scoped Kubernetes credential was rejected. Choose Renew and reconnect to repair it locally.",
    7: "The local connector service could not be managed. Check your user service manager or stop an older foreground connector first.",
    8: "The saved connection belongs to a different context or controller. Reuse the correct registered connection.",
    9: "The selected GPU workspace did not pass its local verification. Check GPU readiness before connecting.",
    10: "The initial setup is incomplete or its owned-resource check failed. Retry the same registration and original context; changed or unrelated resources require local inspection.",
    11: "The public controller CA file could not be read or parsed. Select the verified public certificate on this machine.",
    12: "The existing connector could not be renewed safely. Verify its original Kubernetes identity and local administrator permissions.",
    13: "Kubernetes inventory is not healthy. Verify cluster connectivity and its scoped permissions; inspect controller diagnostics.",
    14: "The fixed operation timed out or was interrupted. Check actual cluster state before retrying.",
    15: "Kernel BPF compatibility could not be verified. Close this assistant and run make provision-local MODE=gpu in your terminal. Approve the read-only kernel check if prompted, then retry this registration. No kernel settings are changed.",
    17: "The local workspace API could not be verified or repaired safely. Existing resources are kept. Use Repair workspace connection; if it fails, check that the original workspace is running and its TLS configuration is intact.",
    16: "Kernel BPF hardening is enabled and is incompatible with this Minikube GPU workflow. Tunnelbun will not lower host hardening. Use an existing GPU-capable Kubernetes cluster instead.",
}


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT/(name+".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def clean(value, maximum):
    return isinstance(value, str) and len(value.encode()) <= maximum and not any(ord(c) < 32 or 127 <= ord(c) < 160 for c in value)


def validate(payload):
    fields = {"action", "connector", "controller", "context", "gpu", "token", "ca"}
    if not isinstance(payload, dict) or set(payload) not in (fields, fields | {"bpf_preflight"}):
        raise ValueError()
    action = payload["action"]
    if "bpf_preflight" in payload:
        check = payload["bpf_preflight"]
        if (action != "create" or not isinstance(check, dict) or set(check) != {"hardened", "checked_at"}
                or type(check["hardened"]) is not bool or type(check["checked_at"]) is not int
                or not 0 <= check["checked_at"] < 2**63):
            raise ValueError()
    if not isinstance(action,str) or action not in HARDWARE_ACTIONS | CONNECT_ACTIONS or type(payload["gpu"]) is not bool:
        raise ValueError()
    for key, limit in (("connector",43), ("controller",512), ("context",200), ("token",43), ("ca",4096)):
        if not clean(payload[key],limit):
            raise ValueError()
    if payload["context"].startswith("-"):
        raise ValueError()
    if action in HARDWARE_ACTIONS:
        if any(payload[k] for k in ("connector","controller","context","token","ca")) or payload["gpu"]:
            raise ValueError()
    else:
        u = urlsplit(payload["controller"])
        if not ID.fullmatch(payload["connector"]) or u.scheme != "https" or not u.hostname or u.username or u.password or u.path not in ("","/") or u.query or u.fragment:
            raise ValueError()
        _ = u.port
        if payload["token"] and not ID.fullmatch(payload["token"]):
            raise ValueError()
        if action not in ("connect","connect-cluster") and (payload["token"] or payload["ca"] or payload["context"] or payload["gpu"]):
            raise ValueError()
        if action == "connect" and payload["context"]:
            raise ValueError()
    return payload


def verify_gpu(gpu):
    config = Path.home()/".kube"/("tunnelbun-"+PROFILE+".config")
    if not config.is_file() or config.is_symlink() or config.stat().st_uid != os.getuid() or config.stat().st_mode & 0o077:
        return False
    env = dict(os.environ, KUBECONFIG=str(config))
    gpu.endpoint(PROFILE, env=env, loopback=True)
    return bool(gpu.cluster_status(PROFILE, env)["ready"])


def verify_ca(value):
    path = Path(value).expanduser()
    if not path.is_absolute():
        raise ValueError()
    path = path.resolve(strict=True)
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > 256*1024:
        raise ValueError()
    ssl.create_default_context(cafile=str(path))
    return str(path)


def start_service(apps, config, c):
    try:
        p = apps.SetupProgress(apps.Client(c["controller"], c["token"], ca=c["controller_ca"]), c["id"])
        apps.authorize_setup(p, "service")
    except (apps.SetupError, OSError, ValueError):
        return 5
    try:
        check_owned_unit(apps,config,c)
        apps.service.install(c["id"], ROOT/"cluster-apps.py", config)
    except (RuntimeError,OSError,ValueError):
        p.update("service","failed")
        return 7
    p.update("service","complete")
    return 0


def check_owned_unit(apps, config, c):
    # Only stop the service generated for this exact configuration and checkout.
    unit = Path.home()/".config/systemd/user"/apps.service.unit_name(c["id"])
    if not unit.exists() and not unit.is_symlink():
        return
    if unit.is_symlink() or not unit.is_file() or unit.stat().st_uid != os.getuid() or unit.stat().st_size > 65536:
        raise RuntimeError("Unowned service")
    expected = apps.service.unit_text((ROOT/"cluster-apps.py").resolve(), config.resolve())
    if unit.read_text() != expected:
        raise RuntimeError("Unexpected service definition")
    return True


def stop_owned(apps, config, c):
    if check_owned_unit(apps,config,c):
        apps.service.stop(c["id"])


def execute(payload):
    request = validate(payload)
    action = request["action"]
    sys.path.insert(0, str(ROOT))
    if action in HARDWARE_ACTIONS:
        gpu = load("gpu-setup")
        try:
            if action == "create":
                gpu.create(PROFILE, browser_approved=True, bpf_preflight=request.get("bpf_preflight"))
            elif action == "recover":
                gpu.recover_local(browser_approved=True)
            elif action == "prepare":
                gpu.prepare_host(check_only=True)
            elif not verify_gpu(gpu):
                return 9
            return 0
        except gpu.WorkspaceRepairError:
            return 17
        except gpu.BPFCheckUnavailable:
            return 15
        except gpu.BPFIncompatible:
            return 16
        except (gpu.SetupError,OSError,ValueError,KeyError,TypeError):
            return 3 if action in ("create", "prepare") else (17 if action == "recover" else 9)
    apps = load("cluster-apps")
    cid = request["connector"]
    try:
        config = apps.resolve_config(None, cid, required=False)
        if config is not None:
            c = apps.read_config(config)
            if apps.origin(c["controller"]) != apps.origin(request["controller"]):
                return 8
            if request["context"] and c["admin_context"] != request["context"]:
                return 8
            if request["token"] and request["token"] != c["token"]:
                return 5
        else:
            if action not in ("connect","connect-cluster"):
                return 4
            if not request["token"] or (action == "connect-cluster" and not request["context"]):
                return 4
            try:
                ca = verify_ca(request["ca"])
            except (OSError,ValueError):
                return 11
            context = PROFILE if action == "connect" else request["context"]
            kubeconfig = str(Path.home()/".kube"/("tunnelbun-"+PROFILE+".config")) if action == "connect" else ""
            if action == "connect":
                gpu = load("gpu-setup")
                try:
                    if not verify_gpu(gpu):
                        return 9
                except (gpu.SetupError,OSError,ValueError,KeyError,TypeError):
                    return 9
            try:
                config = apps.setup(context_hint=context, kubeconfig=kubeconfig,
                                    gpu_inventory=action=="connect" or request["gpu"],
                                    connector_id=cid, controller_hint=request["controller"], guided=True,
                                    browser_token=request["token"], browser_ca=ca)
            except apps.AuthorizationError:
                return 5
            except (apps.SetupError,OSError,ValueError,KeyError,TypeError):
                return 10
            c = apps.read_config(config)
        if action == "connect":
            expected = str(Path.home()/".kube"/("tunnelbun-"+PROFILE+".config"))
            if c["admin_context"] != PROFILE or c.get("admin_kubeconfig") != expected:
                return 8
            gpu = load("gpu-setup")
            try:
                if not verify_gpu(gpu):
                    return 9
                apps.use_admin_config(c)
                if apps.cluster_details(PROFILE) != (c["api"], c["api_ca"]):
                    return 8
            except (gpu.SetupError,apps.SetupError,OSError,ValueError,KeyError,TypeError):
                return 9
        if action == "check":
            code = apps.doctor_code(config)
            return 6 if code=="auth" else 13 if code else 0
        if action == "stop":
            try:
                stop_owned(apps,config,c)
                return 0
            except (RuntimeError,OSError,ValueError):
                return 7
        if action == "repair":
            try:
                p = apps.SetupProgress(apps.Client(c["controller"], c["token"], ca=c["controller_ca"]), cid)
                apps.authorize_setup(p, "service")
            except (apps.SetupError,OSError,ValueError):
                return 5
            try:
                stop_owned(apps,config,c)
                apps.renew_locked(config)
                c = apps.read_config(config)
            except (apps.SetupError,RuntimeError,OSError,ValueError):
                p.update("service","failed")
                return 12
        if action in ("reporting","credentials"):
            try:
                p = apps.SetupProgress(apps.Client(c["controller"], c["token"], ca=c["controller_ca"]), cid)
                apps.authorize_setup(p, "service")
            except (apps.SetupError,OSError,ValueError):
                return 5
        if action == "credentials":
            try:
                stop_owned(apps,config,c)
                apps.enable_credentials(config,browser_approved=True)
                c = apps.read_config(config)
                return start_service(apps,config,c)
            except (apps.SetupError,RuntimeError,OSError,ValueError):
                p.update("service","failed")
                return 12
        if action == "reporting":
            gpu = load("gpu-setup")
            try:
                apps.use_admin_config(c)
                api, ca = apps.cluster_details(c["admin_context"])
                if api != c["api"] or ca != c["api_ca"]:
                    return 8
                gpu.enable_reporting(c["admin_context"], c["api"], c["namespace"], browser_approved=True)
                p.update("service","complete")
                return 0
            except (gpu.SetupError,apps.SetupError,OSError,ValueError):
                p.update("service","failed")
                return 13
        code = apps.doctor_code(config)
        if code:
            return 6 if code == "auth" else 13
        return start_service(apps,config,c)
    except (apps.SetupError,OSError,ValueError,KeyError,TypeError):
        return 1


def main():
    if os.geteuid() == 0 or len(sys.argv) != 1:
        return 2
    try:
        raw = sys.stdin.buffer.read(8193)
        if not raw or len(raw) > 8192:
            return 2
        return execute(json.loads(raw))
    except (ValueError,TypeError,KeyError,UnicodeError):
        return 2
    except Exception:
        return 1


if __name__ == "__main__":
    sys.exit(main())
