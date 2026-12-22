#!/usr/bin/env python3
"""Local, interactive GPU onboarding. Never deletes, recreates or changes existing clusters."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

import cluster_gpu as gpu
import local_cluster_state

# The official ubuntu:24.04 index used by the NVIDIA diagnostic.
TEST_IMAGE = "docker.io/library/ubuntu@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18"
MINIKUBE_VERSION = "v1.39.0"
NAME = re.compile(r"^[a-z][a-z0-9-]{0,30}[a-z0-9]$|^[a-z]$")
CONTEXT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")


class SetupError(Exception):
    pass


class BPFCheckUnavailable(SetupError):
    pass


class BPFIncompatible(SetupError):
    pass


# A read-only terminal observation is useful briefly when procfs is root-only.
# Never persist it, accept it from HTTP, or use it in place of a readable live value.
BPF_PREFLIGHT_TTL_NS = 15 * 60 * 1_000_000_000


def bpf_clock_ns():
    # Include suspended time on laptops. A check made before sleep must
    # not silently remain fresh for hours afterwards.
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def valid_bpf_preflight(value, now=None):
    if (not isinstance(value, dict) or set(value) != {"hardened", "checked_at"}
            or type(value["hardened"]) is not bool or type(value["checked_at"]) is not int):
        return False
    age = (bpf_clock_ns() if now is None else now) - value["checked_at"]
    return 0 <= age <= BPF_PREFLIGHT_TTL_NS


def terminal_bpf_preflight():
    """Only called by the interactive launcher, before opening the browser."""
    return {"hardened": bpf_hardened(), "checked_at": bpf_clock_ns()}


def run(args, *, env=None, data=None, capture=False, timeout=60, check=True):
    try:
        r = subprocess.run(args, input=data, text=True, capture_output=capture,
                           env=env, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SetupError("Could not run " + args[0] + "; check the installation or retry.") from exc
    if check and r.returncode:
        raise SetupError(args[0] + " failed; inspect the local output and retry. Existing clusters were not deleted.")
    return r


def confirm(message, word):
    print(message)
    if input("Type " + word + " to continue: ").strip() != word:
        raise SetupError("Cancelled. No requested changes were made.")


def require(*commands):
    missing = [c for c in commands if not shutil.which(c)]
    if missing:
        raise SetupError("Missing local tools: " + ", ".join(missing) + ". Install them via your distribution or the Kubernetes setup guide.")


def host_gpu():
    if not shutil.which("nvidia-smi"):
        print("NVIDIA driver: not detected. Install the NVIDIA driver for your Linux distribution.")
        return False
    r = run(["nvidia-smi", "--query-gpu=name,memory.total,memory.free,driver_version",
             "--format=csv,noheader,nounits"], capture=True, check=False)
    if r.returncode or not r.stdout.strip():
        print("NVIDIA driver: no working GPU detected.")
        return False
    print("NVIDIA hardware on this machine (model, total MiB, free MiB, driver):")
    print(r.stdout.strip())
    return True


def local_docker():
    require("docker")
    endpoint = os.environ.get("DOCKER_HOST")
    if not endpoint:
        endpoint = run(["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"], capture=True).stdout.strip()
    if endpoint != "unix:///var/run/docker.sock" and endpoint != "unix:///run/docker.sock":
        raise SetupError("Use the local rootful Linux Docker socket. Remote/rootless Docker is not changed by this helper.")
    # Since host configuration must match the actual daemon, refuse remote
    # contexts and rootless mode rather than mutating a different service.
    info = run(["docker", "info", "--format", "{{json .SecurityOptions}}"], capture=True)
    if "rootless" in info.stdout:
        raise SetupError("Rootless Docker GPU setup requires separate runtime configuration.")
    version = run(["docker", "version", "--format", "{{.Server.Version}}"], capture=True).stdout.strip()
    if not re.match(r"^[0-9]+\.", version) or int(version.split(".")[0]) < 28:
        raise SetupError("Docker Engine 28+ is required for local port isolation. Upgrade Docker first.")


def docker_gpu():
    if not shutil.which("nvidia-ctk"):
        print("NVIDIA Container Toolkit: missing.")
        return False
    print("NVIDIA Container Toolkit:", run(["nvidia-ctk", "--version"], capture=True).stdout.strip() or "installed")
    r = run(["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
             "--security-opt", "no-new-privileges", "--gpus", "all", TEST_IMAGE, "nvidia-smi", "-L"],
            timeout=180, check=False)
    if r.returncode:
        print("Docker GPU access: not working. Configure the NVIDIA container runtime.")
    else:
        print("Docker GPU access: verified.")
    return r.returncode == 0


NVIDIA_KEY = Path("/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg")
NVIDIA_SOURCE = Path("/etc/apt/sources.list.d/nvidia-container-toolkit.list")
NVIDIA_REPO = "https://nvidia.github.io/libnvidia-container/stable/deb/$(ARCH) /"


def trusted_apt_file(path):
    if path.is_symlink():
        raise SetupError(f"Refusing symlink at {path}. Review the existing apt configuration.")
    if not path.exists():
        return False
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise SetupError(f"Expected a root-owned, non-writable regular apt file at {path}.")
    if info.st_size > 1024 * 1024:
        raise SetupError(f"Unexpectedly large NVIDIA apt file at {path}.")
    return True


def key_fingerprints(path):
    r = run(["gpg", "--batch", "--no-options", "--with-colons", "--show-keys", str(path)], capture=True)
    fingerprints = sorted(line.split(":")[9].upper() for line in r.stdout.splitlines()
                          if line.startswith("fpr:") and len(line.split(":")) > 9)
    if not fingerprints or any(not re.fullmatch(r"[0-9A-F]{40,64}", f) for f in fingerprints):
        raise SetupError("Could not verify NVIDIA repository key fingerprints.")
    return fingerprints


def ensure_nvidia_repository(keypath=NVIDIA_KEY, sourcepath=NVIDIA_SOURCE):
    """Resume the official stable signed repository without replacing files."""
    key_exists = trusted_apt_file(keypath)
    source_exists = trusted_apt_file(sourcepath)
    expected = "deb [signed-by=" + str(keypath) + "] " + NVIDIA_REPO
    if source_exists:
        active = [" ".join(line.split()) for line in sourcepath.read_text().splitlines()
                  if line.strip() and not line.lstrip().startswith("#")]
        if active != [expected]:
            raise SetupError(f"Existing {sourcepath} differs from the official stable signed source. No apt files changed. Review it against https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/install-guide.html")
    # Fetch from NVIDIA's fixed HTTPS key URL even when only the source is
    # missing, to avoid trusting an unrelated or stale pre-existing keyring.
    with tempfile.TemporaryDirectory(prefix="tunnelbun-gpu-") as tmp:
        key, ring, source = (Path(tmp)/x for x in ("key", "keyring", "source"))
        run(["curl", "--fail", "--silent", "--show-error", "--location", "--proto", "=https",
             "--proto-redir", "=https", "https://nvidia.github.io/libnvidia-container/gpgkey", "-o", str(key)])
        run(["gpg", "--batch", "--dearmor", "-o", str(ring), str(key)])
        current = key_fingerprints(ring)
        if key_exists and key_fingerprints(keypath) != current:
            raise SetupError(f"Existing keyring {keypath} does not match the current NVIDIA signing key. No apt files were overwritten.")
        if not key_exists:
            run(["sudo", "install", "-o", "root", "-g", "root", "-m", "0644", str(ring), str(keypath)])
            print("Installed missing NVIDIA repository keyring.")
        if not source_exists:
            source.write_text(expected + "\n")
            run(["sudo", "install", "-o", "root", "-g", "root", "-m", "0644", str(source), str(sourcepath)])
            print("Installed missing NVIDIA stable repository source.")
    if key_exists and source_exists:
        print("NVIDIA stable repository and signing key verified.")
    print("NVIDIA repository ready; refreshing apt indexes.")


def prepare_host(check_only=False):
    if platform.system() != "Linux" or not host_gpu():
        raise SetupError("A working NVIDIA Linux driver is required. Tunnelbun never replaces GPU drivers.")
    local_docker()
    if docker_gpu():
        return
    if check_only:
        raise SetupError("NVIDIA host preparation is required. Start the assistant with make provision-local-gpu to approve the one-time host changes.")
    require("sudo", "systemctl")
    missing = not shutil.which("nvidia-ctk")
    if missing:
        require("apt-get", "curl", "gpg")
        if not Path("/etc/debian_version").is_file():
            raise SetupError("Automatic Toolkit installation supports Ubuntu/Debian. Follow https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/install-guide.html")
    confirm("This will " + ("add the signed NVIDIA apt repository, install the Container Toolkit, " if missing else "") +
            "configure local Docker and restart its daemon. Existing container services may briefly stop. No cluster is removed.",
            "PREPARE GPU")
    if missing:
        # Complete missing key/source before apt update: an enabled source
        # with a missing key would otherwise fail before we can repair it.
        ensure_nvidia_repository()
        run(["sudo", "apt-get", "update"], timeout=300)
        run(["sudo", "apt-get", "install", "-y", "--no-install-recommends", "nvidia-container-toolkit"], timeout=300)
    run(["sudo", "nvidia-ctk", "runtime", "configure", "--runtime=docker"])
    run(["sudo", "systemctl", "restart", "docker"], timeout=120)
    if not docker_gpu():
        raise SetupError("Docker still cannot access the GPU. Existing clusters remain intact; review NVIDIA runtime diagnostics.")


def kubectl(context, *args, env=None, capture=True, check=True, data=None):
    if not CONTEXT.fullmatch(context):
        raise SetupError("Choose an explicit valid kubectl context.")
    return run(["kubectl", "--context", context, "--request-timeout=20s", *args],
               env=env, capture=capture, check=check, data=data, timeout=35)


def endpoint(context, expected="", env=None, loopback=False):
    require("kubectl")
    obj = json.loads(kubectl(context, "config", "view", "--minify", "-o", "json", env=env).stdout)
    clusters = obj.get("clusters", [])
    if len(clusters) != 1:
        raise SetupError("Cannot verify exactly one selected cluster.")
    c = clusters[0]["cluster"]
    api = c["server"].rstrip("/")
    u = urlsplit(api)
    if (u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment
            or u.path or c.get("insecure-skip-tls-verify") or c.get("proxy-url") or c.get("tls-server-name")):
        raise SetupError("Use a verified direct HTTPS Kubernetes API. Never disable TLS verification.")
    if expected and api != expected.rstrip("/"):
        raise SetupError("The kubeconfig endpoint differs from the selected Tunnelbun cluster. Select the original kubeconfig.")
    if loopback and u.hostname != "127.0.0.1":
        raise SetupError("New GPU development cluster did not expose a loopback-only API. Inspect its network before connecting.")
    return api


def cluster_status(context, env=None):
    response = kubectl(context, "get", "nodes", "-o", "json", env=env)
    return gpu.node_summary(json.loads(response.stdout)["items"])


def print_cluster(status):
    print(f"Kubernetes NVIDIA GPUs: {status['total']} registered; {status['ready']} on {status['nodes']} ready uncordoned node(s).")
    if not status["ready"]:
        print("GPU resources are not ready. On an existing Kind/k3d cluster, the device plugin alone cannot add missing host passthrough.")
        print("For the simplest local setup use: python3 deploy/gpu-setup.py create")
        print("For an existing native Kubernetes GPU node, configure NVIDIA runtime and device plugin there: https://github.com/NVIDIA/k8s-device-plugin")


def inspect(context, expected="", env=None):
    print("Checking the management machine (which might not itself run GPU workloads).")
    if platform.system() == "Linux" and host_gpu():
        try:
            local_docker()
            docker_gpu()
        except SetupError as e:
            print(e)
    if context:
        endpoint(context, expected, env)
        print_cluster(cluster_status(context, env))
    else:
        print("No cluster selected. Use create for a new GPU development cluster.")
    print("Host or allocatable GPU counts are not proof of workload CUDA support or ZDR. The Private AI wizard runs a scheduled probe before downloading models.")


def enable_reporting(context, expected, namespace, env=None, browser_approved=False):
    # An explicitly selected, TLS-verified cluster. Never use a default
    # context or accept a caller-supplied RBAC definition.
    if not expected:
        raise SetupError("Use the exact context and endpoint from the GPU setup page.")
    endpoint(context, expected, env)
    if not gpu.NAMESPACE.fullmatch(namespace):
        raise SetupError("Select the dedicated Tunnelbun connector namespace.")
    kubectl(context, "-n", namespace+"-control", "get", "serviceaccount", "connector", env=env)
    objects = gpu.inventory_objects(namespace)
    if not browser_approved:
        confirm("Allow this connector to list Kubernetes node resources (read-only). Only aggregate GPU counts are sent to Tunnelbun.",
                "ENABLE GPU REPORTING")
    for obj in objects:
        kind, name = obj["kind"].lower(), obj["metadata"]["name"]
        existing = kubectl(context, "get", kind, name, "--ignore-not-found", "-o", "json", env=env)
        if existing.stdout.strip():
            current = json.loads(existing.stdout)
            fields = ("rules",) if kind == "clusterrole" else ("roleRef", "subjects")
            if any(current.get(k) != obj[k] for k in fields):
                raise SetupError("Existing GPU reporting permission differs. Inspect it locally; nothing is overwritten.")
        else:
            kubectl(context, "create", "-f", "-", data=json.dumps(obj), env=env, capture=False)
    print("GPU reporting enabled. Run or restart the updated connector; refresh Tunnelbun after its next poll.")
    print("To revoke reporting locally:")
    for obj in reversed(objects):
        print(shlex.join(["kubectl","--context",context,"delete",obj["kind"].lower(),obj["metadata"]["name"]]))


def install_minikube(browser_approved=False):
    existing = shutil.which("minikube")
    if existing:
        return existing
    arch = {"x86_64":"amd64", "aarch64":"arm64"}.get(platform.machine())
    if not arch:
        raise SetupError("Install Minikube manually on this architecture: https://minikube.sigs.k8s.io/docs/start/")
    require("curl")
    dest = Path.home()/".local/bin/minikube"
    if dest.exists() or dest.is_symlink():
        raise SetupError("Existing Minikube binary is not on PATH; review it or add ~/.local/bin to PATH.")
    if not browser_approved:
        confirm("Download Minikube " + MINIKUBE_VERSION + " from its official release site, check its published SHA256, and install it under ~/.local/bin (no sudo).", "INSTALL MINIKUBE")
    with tempfile.TemporaryDirectory(prefix="tunnelbun-minikube-") as tmp:
        binary, checksum = Path(tmp)/"minikube", Path(tmp)/"sha256"
        url = "https://storage.googleapis.com/minikube/releases/" + MINIKUBE_VERSION + "/minikube-linux-" + arch
        for remote, local in [(url,binary),(url+".sha256",checksum)]:
            run(["curl","--fail","--silent","--show-error","--location","--proto","=https","--proto-redir","=https",remote,"-o",str(local)], timeout=300)
        expected = checksum.read_text().split()[0].lower()
        with binary.open("rb") as f:
            actual = hashlib.file_digest(f,"sha256").hexdigest()
        if not re.fullmatch(r"[0-9a-f]{64}",expected) or actual != expected:
            raise SetupError("Minikube checksum did not match; not installed.")
        dest.parent.mkdir(parents=True,exist_ok=True)
        # Exclusive create to avoid replacing another local release.
        with dest.open("xb") as out, binary.open("rb") as src:
            shutil.copyfileobj(src,out)
        dest.chmod(0o755)
    return str(dest)


def bpf_hardened(allow_sudo=True, preflight=None):
    bpf = Path("/proc/sys/net/core/bpf_jit_harden")
    try:
        value = bpf.read_text().strip()
    except FileNotFoundError:
        return False
    except PermissionError:
        if not allow_sudo:
            if valid_bpf_preflight(preflight):
                return preflight["hardened"]
            raise BPFCheckUnavailable("Kernel compatibility requires a fresh read-only terminal check. Restart with make provision-local MODE=gpu.")
        require("sudo", "sysctl")
        print("Checking read-only kernel BPF setting with sudo (no settings are changed).", flush=True)
        try:
            value = run(["sudo", "sysctl", "-n", "net.core.bpf_jit_harden"], capture=True).stdout.strip()
        except SetupError:
            raise BPFCheckUnavailable("Could not read kernel BPF setting with sudo. Check local administrator access.") from None
    except OSError:
        raise BPFCheckUnavailable("Could not read kernel BPF setting; run sudo sysctl net.core.bpf_jit_harden locally.") from None
    if value not in ("0", "1", "2"):
        raise BPFCheckUnavailable("Unexpected kernel BPF setting; run sudo sysctl net.core.bpf_jit_harden locally.")
    return value != "0"


class WorkspaceRepairError(SetupError):
    pass


def normalize_local_api(profile, config):
    """Repair only the dedicated config, after verifying Docker mapping and TLS."""
    local_docker()
    if config.is_symlink() or not config.is_file() or config.stat().st_uid != os.getuid() or config.stat().st_mode & 0o077:
        raise WorkspaceRepairError("Dedicated configuration is not a private regular file.")
    original = config.read_bytes()
    info = json.loads(run(["docker", "inspect", "--type=container", profile], capture=True).stdout)
    if len(info) != 1 or info[0].get("Name") != "/"+profile or not info[0].get("State", {}).get("Running"):
        raise WorkspaceRepairError("The selected local container is not running.")
    node = info[0]
    network = node["NetworkSettings"]
    ports = network.get("Ports") or {}
    if any(b.get("HostIp") not in ("127.0.0.1", "::1") for bindings in ports.values() for b in (bindings or [])):
        raise WorkspaceRepairError("Workspace has non-loopback published ports.")
    bindings = [b for b in (ports.get("8443/tcp") or []) if b.get("HostIp") == "127.0.0.1"]
    if len(bindings) != 1 or not str(bindings[0].get("HostPort", "")).isdigit():
        raise WorkspaceRepairError("Cannot identify a unique loopback Kubernetes API port.")
    port = int(bindings[0]["HostPort"])
    if not 1 <= port <= 65535:
        raise WorkspaceRepairError("Invalid Kubernetes API port.")
    target = f"https://127.0.0.1:{port}"
    ips = {n.get("IPAddress") for n in (network.get("Networks") or {}).values() if n.get("IPAddress")}
    env = dict(os.environ, KUBECONFIG=str(config))
    old = endpoint(profile, env=env)
    u = urlsplit(old)
    if old != target and not (u.hostname in ips and u.port == 8443):
        raise WorkspaceRepairError("Existing API does not match the selected local container.")
    # Stage in the same directory so relative certificate paths remain valid.
    with tempfile.NamedTemporaryFile(dir=config.parent, prefix=".tunnelbun-api-", delete=False) as tmp:
        staged = Path(tmp.name)
        tmp.write(original)
    try:
        stage_env = dict(env, KUBECONFIG=str(staged))
        obj = json.loads(kubectl(profile, "config", "view", "-o", "json", env=stage_env).stdout)
        contexts = obj.get("contexts") or []
        if len(contexts) != 1 or contexts[0].get("name") != profile or contexts[0].get("context", {}).get("cluster") != profile or len(obj.get("clusters") or []) != 1:
            raise WorkspaceRepairError("Dedicated configuration has unexpected contexts.")
        kubectl(profile, "config", "set-cluster", profile, "--server="+target, env=stage_env)
        kubectl(profile, "config", "use-context", profile, env=stage_env)
        endpoint(profile, expected=target, env=stage_env, loopback=True)
        kubectl(profile, "get", "nodes", "-o", "name", env=stage_env)
        if config.is_symlink() or config.read_bytes() != original:
            raise WorkspaceRepairError("Configuration changed during verification; retry.")
        staged.chmod(0o600)
        os.replace(staged, config)
    finally:
        staged.unlink(missing_ok=True)


def create(profile, browser_approved=False, bpf_preflight=None):
    if not NAME.fullmatch(profile):
        raise SetupError("Choose a new cluster name of 1–32 lowercase letters, digits or hyphens.")
    require("kubectl")
    config = Path.home()/".kube"/("tunnelbun-"+profile+".config")
    mini_home = Path(os.environ.get("MINIKUBE_HOME",str(Path.home())))
    saved = [base/"profiles"/profile for base in (Path.home()/".minikube", mini_home, mini_home/".minikube")]
    owner = config.with_suffix(".owned")
    if config.exists() or config.is_symlink() or owner.exists() or owner.is_symlink():
        try:
            local_docker()
            local_cluster_state.private_artifacts(config, os.getuid())
            if not local_cluster_state.absent(profile, Path.home(), lambda *args: run(list(args), capture=True, check=False), mini_home):
                raise SetupError("An existing cluster must be preserved; use Repair workspace connection.")
            config.unlink(missing_ok=True)
            owner.unlink(missing_ok=True)
            print("Removed orphaned dedicated GPU configuration.")
        except (RuntimeError, OSError) as exc:
            raise SetupError(str(exc)) from exc
    if any(p.exists() or p.is_symlink() for p in saved):
        raise SetupError("A saved profile already exists; no recreation.")
    print("Checking local Docker and existing cluster names.")
    local_docker()
    names = run(["docker","ps","-a","--format","{{.Names}}"],capture=True).stdout.splitlines()
    if profile in names:
        raise SetupError("A Docker container with this profile name already exists. Choose another name.")
    # Do not weaken host BPF settings for development convenience.
    print("Checking kernel BPF compatibility (read-only).")
    if (bpf_hardened(allow_sudo=False, preflight=bpf_preflight) if browser_approved else bpf_hardened()):
        raise BPFIncompatible("Minikube's NVIDIA Docker workflow requires bpf_jit_harden=0. Tunnelbun will not lower a host hardening setting. Use an existing GPU-capable native cluster instead.")
    print("Preparing NVIDIA container access.")
    if browser_approved:
        prepare_host(check_only=True)
    else:
        prepare_host()
    print("Checking Minikube installation and profiles.")
    mini = install_minikube(browser_approved=True) if browser_approved else install_minikube()
    # Minikube knows about profiles whose node containers no longer exist.
    # Refuse both healthy and invalid saved profiles rather than repairing one.
    listing = run([mini,"profile","list","-o","json"],capture=True,check=False)
    if listing.returncode and any(marker in (listing.stdout + listing.stderr).lower() for marker in ("no profiles found", "no minikube profile was found", "mk_usage_no_profile")):
        profiles = {}
    elif listing.returncode:
        raise SetupError("Could not inspect existing Minikube profiles; no cluster created.")
    else:
        try:
            profiles = json.loads(listing.stdout)
        except ValueError:
            raise SetupError("Minikube profile list did not return JSON; run minikube profile list -o json locally.") from None
        if not isinstance(profiles, dict):
            raise SetupError("Unexpected Minikube profile inventory; no cluster created.")
    for group in ("valid","invalid","Valid","Invalid"):
        if any(item.get("Name", item.get("name", "")) == profile for item in (profiles.get(group) or [])):
            raise SetupError("A Minikube profile with this name exists; choose another name.")
    flags = run([mini,"start","--help"],capture=True).stdout
    if any(flag not in flags for flag in ("--gpus","--listen-address","--container-runtime","--cni","--keep-context")):
        raise SetupError("This Minikube version lacks required GPU/private API flags; upgrade it first.")
    # 65% of host RAM, with room for the controller and ordinary dev services.
    total_mib = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // (1024*1024)
    memory = min(32768, int(total_mib*0.65))
    if memory < 10240:
        raise SetupError("Insufficient host RAM for the default 8 GiB AI workspace plus Kubernetes. Use a larger machine or an existing GPU cluster.")
    cpus = min(4, max(2,(os.cpu_count() or 2)//2))
    if not browser_approved:
        confirm(f"Create a new local Minikube GPU cluster '{profile}' ({cpus} CPUs, {memory} MiB RAM), with Calico NetworkPolicy support and loopback API. Existing Kind/Minikube clusters and their kubeconfigs are kept.", "CREATE GPU CLUSTER")
    if browser_approved and bpf_hardened(allow_sudo=False, preflight=bpf_preflight):
        raise BPFIncompatible("Kernel BPF hardening is enabled; no workspace has been created.")
    config.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    fd = os.open(config,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w") as out:
        json.dump({"apiVersion":"v1","kind":"Config","clusters":[],"contexts":[],"users":[],"current-context":""},out)
    env = dict(os.environ,KUBECONFIG=str(config))
    run([mini,"start","--profile",profile,"--driver=docker","--container-runtime=docker","--gpus=all",
         "--listen-address=127.0.0.1","--keep-context","--cni=calico",f"--memory={memory}mb",f"--cpus={cpus}",
         "--interactive=false"],env=env,timeout=1200)
    # Record only a cluster actually created by this workflow. A recovered
    # kubeconfig does not establish ownership and must never authorize deletion.
    container_id = run(["docker", "inspect", "--format", "{{.Id}}", profile], capture=True).stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{64}", container_id):
        raise SetupError("Could not record ownership of the new cluster; inspect it locally before reset.")
    fd = os.open(owner, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as out:
        out.write(container_id+"\n")
        out.flush()
        os.fsync(out.fileno())
    try:
        normalize_local_api(profile, config)
    except (SetupError, OSError, ValueError, KeyError, TypeError) as exc:
        raise WorkspaceRepairError("Workspace created but private API verification failed. Repair the existing connection.") from exc
    ports = json.loads(run(["docker","inspect","--format","{{json .NetworkSettings.Ports}}",profile],capture=True).stdout)
    if any(b.get("HostIp") not in ("127.0.0.1","::1") for bindings in (ports or {}).values() if bindings for b in bindings):
        raise SetupError("Unexpected non-loopback published port. Inspect the new development cluster before connecting.")
    # The NVIDIA driver addon usually enables the plugin automatically. Give
    # registration time, then explicitly enable the bundled plugin if needed.
    for phase in range(2):
        for i in range(12):
            status = cluster_status(profile,env)
            if status["ready"]:
                break
            time.sleep(5)
        if status["ready"]:
            break
        if phase == 0:
            run([mini,"addons","enable","nvidia-device-plugin","--profile",profile],env=env,timeout=180)
    print_cluster(status)
    if not status["ready"]:
        raise SetupError("New cluster exists but the NVIDIA device plugin has not registered a GPU. Inspect it locally; no automatic deletion.")
    print("GPU cluster ready. Open Private AI in Tunnelbun, choose Connect a cluster, register it and use these commands.")
    print("Use the connection-specific command from the Tunnelbun dashboard; do not register a second connector.")
    print("Before running the reviewed Private AI launch command, select this same kubeconfig:")
    print("export KUBECONFIG=" + shlex.quote(str(config)))
    print("Choose the new cluster in Private AI. Runtime, CNI and retention controls must still pass its separate scheduled preflight.")


def recover_local(browser_approved=False):
    """Copy an existing, verified local context; never create or replace a cluster."""
    profile = "tunnelbun-gpu"
    config = Path.home()/".kube"/("tunnelbun-"+profile+".config")
    if config.exists() or config.is_symlink():
        if not browser_approved:
            confirm("Verify and repair the dedicated local API configuration without changing the cluster.", "RECOVER WORKSPACE")
        normalize_local_api(profile, config)
        status = cluster_status(profile, dict(os.environ, KUBECONFIG=str(config)))
        print_cluster(status)
        if not status["ready"]:
            raise SetupError("API repaired but GPU is not ready.")
        return
    endpoint(profile, loopback=True)
    if not cluster_status(profile)["ready"]:
        raise SetupError("The existing workspace is not ready. No configuration was changed.")
    if not browser_approved:
        confirm("Recover the connection to the existing local AI workspace without changing the cluster.", "RECOVER WORKSPACE")
    raw = kubectl(profile, "config", "view", "--minify", "--flatten", "--raw", "-o", "json").stdout
    obj = json.loads(raw)
    if len(obj.get("contexts", [])) != 1 or obj.get("current-context") != profile:
        raise SetupError("The existing connection could not be identified safely.")
    # Validate the exact exported snapshot before publishing it.
    import tempfile
    config.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.NamedTemporaryFile(mode="w", dir=config.parent, prefix=".tunnelbun-recovery-") as tmp:
        tmp.write(raw)
        tmp.flush()
        env = dict(os.environ, KUBECONFIG=tmp.name)
        endpoint(profile, env=env, loopback=True)
        if not cluster_status(profile, env)["ready"]:
            raise SetupError("The recovered connection did not pass verification.")
        os.fsync(tmp.fileno())
        os.link(tmp.name, config)  # Atomic publication; fails if destination exists.
    print("Existing AI workspace connection recovered. Return to guided setup.")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--context", default="")
    p.add_argument("--endpoint", default="")
    p.add_argument("--namespace", default="")
    p.add_argument("--kubeconfig", default="", help="Dedicated private kubeconfig, if used")
    p.add_argument("--profile", default="tunnelbun-gpu")
    p.add_argument("action", choices=["inspect","verify-local","prepare-host","enable-reporting","create","recover-local"])
    a = p.parse_args()
    if os.geteuid() == 0:
        p.error("Run as your normal Docker/Kubernetes management user, not root.")
    try:
        env = dict(os.environ,KUBECONFIG=str(Path(a.kubeconfig).expanduser().resolve(strict=True))) if a.kubeconfig else None
    except OSError:
        raise SetupError("Selected kubeconfig is missing or inaccessible. Create the GPU cluster first or select an existing kubeconfig.") from None
    if a.action == "inspect":
        inspect(a.context,a.endpoint,env)
    elif a.action == "verify-local":
        if not a.context or not a.kubeconfig:
            raise SetupError("Select the dedicated local context and kubeconfig.")
        endpoint(a.context, a.endpoint, env, loopback=True)
        status = cluster_status(a.context, env)
        print_cluster(status)
        if not status["ready"]:
            raise SetupError("The selected development cluster has no ready NVIDIA GPU. Repair it before connecting; no recreation was attempted.")
    elif a.action == "recover-local":
        recover_local()
    elif a.action == "prepare-host":
        prepare_host()
    elif a.action == "enable-reporting":
        enable_reporting(a.context,a.endpoint,a.namespace,env)
    else:
        create(a.profile)


if __name__ == "__main__":
    try:
        main()
    except (SetupError, ValueError, KeyError, TypeError, AttributeError, IndexError, OSError) as e:
        # No raw kubeconfig, API response or token ever printed.
        print("GPU setup: " + (str(e) if isinstance(e,SetupError) else "Could not verify the local configuration. Review the selected tools and kubeconfig."), file=sys.stderr)
        sys.exit(1)
    except (KeyboardInterrupt, EOFError):
        print("\nGPU setup cancelled; any completed changes are retained for inspection.", file=sys.stderr)
        sys.exit(1)
