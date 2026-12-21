"""Short-lived, WireGuard-only TCP publications for the application connector.

The Kubernetes transport is a namespace-scoped kubectl port-forward on loopback.
No public Service, host port, shell, admin kubeconfig, or arbitrary dial target.
"""
import ipaddress
import json
import os
import re
import select
import socket
import subprocess
import threading
import time

IFACE = re.compile(r"[A-Za-z0-9_.-]{1,15}\Z")
NAME = re.compile(r"[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?\Z")
ID = re.compile(r"[A-Za-z0-9_-]{43}\Z")
UID = re.compile(r"[A-Za-z0-9-]{1,80}\Z")
READY = re.compile(rb"^Forwarding from 127\.0\.0\.1:([0-9]+) -> [0-9]+\r?$", re.M)
PRIVATE = tuple(ipaddress.IPv4Network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
MAX_PUBLICATIONS = 8
MAX_CONNECTIONS = 32


def private_ip(raw):
    try:
        a = ipaddress.IPv4Address(raw)
        return any(a in p for p in PRIVATE)
    except (ValueError, TypeError):
        return False


def interface_index(interface, address):
    """Verify the actual Linux device is a WireGuard link with the selected IP."""
    if not IFACE.fullmatch(interface) or not private_ip(address):
        raise ValueError("Invalid mesh interface or IP")
    def ip(*args):
        return json.loads(subprocess.check_output(["ip", "-j", *args], timeout=2, stderr=subprocess.DEVNULL))
    link = ip("-d", "link", "show", "dev", interface)
    if len(link) != 1 or link[0].get("linkinfo", {}).get("info_kind") != "wireguard" or "UP" not in link[0].get("flags", []):
        raise ValueError("Selected interface is not an active WireGuard link")
    addrs = ip("address", "show", "dev", interface)
    if len(addrs) != 1 or addrs[0]["ifindex"] != link[0]["ifindex"] or not any(a.get("family") == "inet" and a.get("local") == address for a in addrs[0].get("addr_info", [])):
        raise ValueError("Selected overlay IP is not on this interface")
    return link[0]["ifindex"]


def mesh_role_objects(ns):
    return [
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "connector-mesh", "namespace": ns},
         "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]},
                   {"apiGroups": [""], "resources": ["pods/portforward"], "verbs": ["get", "create"]}]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": "connector-mesh", "namespace": ns},
         "subjects": [{"kind": "ServiceAccount", "name": "connector", "namespace": ns + "-control"}],
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "connector-mesh"}},
    ]


def validate_lease(lease, config, inventory):
    fields = {"id", "name", "uid", "ip", "port", "target", "allow"}
    if not isinstance(lease, dict) or set(lease) != fields:
        raise ValueError("Invalid mesh lease fields")
    if not ID.fullmatch(lease["id"]) or not NAME.fullmatch(lease["name"]) or not UID.fullmatch(lease["uid"]):
        raise ValueError("Invalid mesh lease identity")
    if lease["ip"] != config["mesh_ip"] or not private_ip(lease["ip"]):
        raise ValueError("Lease does not belong to this mesh host")
    if type(lease["port"]) is not int or not 1024 <= lease["port"] <= 65535 or type(lease["target"]) is not int or not 1 <= lease["target"] <= 65535:
        raise ValueError("Invalid mesh lease port")
    allow = lease["allow"]
    if not isinstance(allow, list) or not 1 <= len(allow) <= 32 or not all(private_ip(p) and p != lease["ip"] for p in allow) or len(set(allow)) != len(allow):
        raise ValueError("Invalid mesh source allowlist")
    # Never allow a controller to select an arbitrary backend or stale Deployment.
    if not any(a["name"] == lease["name"] and a["uid"] == lease["uid"] and a["port"] == lease["target"] and a["service"] and a["ready"] > 0 and a["replicas"] > 0 for a in inventory):
        raise ValueError("Lease target not verified in current inventory")
    return lease


def restricted_listener(config, port):
    if not 1024 <= port <= 65535:
        raise ValueError("Invalid listening port")
    idx = interface_index(config["mesh_interface"], config["mesh_ip"])
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        # No fallback to an address-only or wildcard bind; fail on unsupported kernels.
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, config["mesh_interface"].encode() + b"\0")
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((config["mesh_ip"], port))
        listener.listen(32)
        listener.settimeout(.25)
        return listener, idx
    except BaseException:
        listener.close()
        raise


def port_forward(config, lease):
    """Create a short-lived kubeconfig in an anonymous Linux memory file."""
    kube = {
        "apiVersion": "v1", "kind": "Config",
        "clusters": [{"name": "cluster", "cluster": {"server": config["api"], "certificate-authority-data": config["api_ca"]}}],
        "users": [{"name": "connector", "user": {"token": config["api_token"]}}],
        "contexts": [{"name": "scope", "context": {"cluster": "cluster", "user": "connector", "namespace": config["namespace"]}}],
        "current-context": "scope",
    }
    fd = os.memfd_create("tunnelbun-port-forward", os.MFD_CLOEXEC)
    try:
        with os.fdopen(os.dup(fd), "wb") as file:
            file.write(json.dumps(kube).encode())
        os.lseek(fd, 0, os.SEEK_SET)
        env = {k: v for k, v in os.environ.items() if k.lower() not in {"http_proxy", "https_proxy", "all_proxy", "no_proxy", "kubeconfig"}}
        proc = subprocess.Popen(["kubectl", "--kubeconfig", "/proc/self/fd/" + str(fd),
                                 "--context", "scope", "-n", config["namespace"], "port-forward",
                                 "--address", "127.0.0.1", "--pod-running-timeout=8s",
                                 "service/tb-" + lease["name"], ":" + str(lease["target"])],
                                pass_fds=(fd,), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, env=env, start_new_session=True)
        os.set_blocking(proc.stdout.fileno(), False)
        return proc
    finally:
        os.close(fd)


def close_socket(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


class Publication:
    def __init__(self, config, lease, deadline):
        self.config, self.lease, self.deadline = config, lease, deadline
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.listener = None
        self.proc = None
        self.active = set()
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.ready = False
        self.worker = threading.Thread(target=self.run, daemon=True)
        self.worker.start()

    def live(self):
        return not self.stop.is_set() and time.monotonic() < self.deadline

    def renew(self, deadline):
        with self.lock:
            if self.live():
                self.deadline = deadline
                return True
            return False

    def reported_ready(self):
        with self.lock:
            return self.ready and self.live() and self.proc is not None and self.proc.poll() is None

    def close(self):
        self.stop.set()
        with self.lock:
            self.ready = False
            if self.listener:
                self.listener.close()
            for sock in list(self.active):
                close_socket(sock)
            if self.proc and self.proc.poll() is None:
                try:
                    self.proc.terminate()
                except ProcessLookupError:
                    pass
        if threading.current_thread() != self.worker:
            self.worker.join(timeout=1)

    def run(self):
        try:
            listener, index = restricted_listener(self.config, self.lease["port"])
            with self.lock:
                self.listener = listener
                if not self.live():
                    return
                self.proc = port_forward(self.config, self.lease)
            buf = b""
            start = time.monotonic()
            local_port = None
            while self.live() and self.proc.poll() is None and time.monotonic() - start < 10:
                if select.select([self.proc.stdout], [], [], .2)[0]:
                    buf += os.read(self.proc.stdout.fileno(), 8192)
                    if len(buf) > 32768:
                        return
                    match = READY.search(buf)
                    if match:
                        local_port = int(match.group(1))
                        break
            if not local_port or not 1024 <= local_port <= 65535 or not self.live():
                if self.live():
                    print("Private application backend unavailable; verify the namespace port-forward permission and pod readiness.", flush=True)
                return
            with self.lock:
                if not self.live():
                    return
                self.ready = True
            last_check = 0
            while self.live() and self.proc.poll() is None:
                if time.monotonic() - last_check > 2:
                    if interface_index(self.config["mesh_interface"], self.config["mesh_ip"]) != index:
                        return
                    last_check = time.monotonic()
                # Drain kubectl's connection notices without retaining them.
                if select.select([self.proc.stdout], [], [], 0)[0]:
                    os.read(self.proc.stdout.fileno(), 8192)
                try:
                    incoming, addr = listener.accept()
                except socket.timeout:
                    continue
                if not self.live() or addr[0] not in self.lease["allow"] or not self.slots.acquire(blocking=False):
                    incoming.close()
                    continue
                with self.lock:
                    if not self.live():
                        incoming.close()
                        self.slots.release()
                        continue
                    self.active.add(incoming)
                threading.Thread(target=self.relay, args=(incoming, local_port), daemon=True).start()
        except (OSError, ValueError, subprocess.SubprocessError, KeyError, AttributeError):
            print("Private application listener unavailable; verify interface, port and Kubernetes permissions.", flush=True)
        finally:
            self.close()
            if self.proc:
                try:
                    self.proc.wait(timeout=.5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
                self.proc.stdout.close()

    def relay(self, incoming, local_port):
        outgoing = None
        try:
            if not self.live() or self.proc.poll() is not None:
                return
            outgoing = socket.create_connection(("127.0.0.1", local_port), timeout=2)
            with self.lock:
                if not self.live():
                    return
                self.active.add(outgoing)
            incoming.settimeout(2)
            outgoing.settimeout(2)
            read = [incoming, outgoing]
            while read and self.live():
                readable, _, _ = select.select(read, [], [], .25)
                for sock in readable:
                    data = sock.recv(65536)
                    other = outgoing if sock is incoming else incoming
                    if data:
                        if not self.live():
                            return
                        other.sendall(data)
                    else:
                        read.remove(sock)
                        other.shutdown(socket.SHUT_WR)
        except (OSError, ValueError):
            pass
        finally:
            with self.lock:
                for sock in (incoming, outgoing):
                    if sock is not None:
                        self.active.discard(sock)
                        close_socket(sock)
            self.slots.release()


class MeshRuntime:
    def __init__(self, config):
        self.config = config
        self.workers = {}
        self.enabled = all(k in config for k in ("mesh_node", "mesh_ip", "mesh_interface"))

    def report(self):
        if not self.enabled:
            return {}
        try:
            interface_index(self.config["mesh_interface"], self.config["mesh_ip"])
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            self.clear()
            return {}
        return {"mesh_node": self.config["mesh_node"], "mesh_ip": self.config["mesh_ip"],
                "mesh_ready": [k for k, p in self.workers.items() if p.reported_ready()]}

    def sync(self, reply, inventory, request_started):
        if not self.enabled:
            return
        try:
            leases = reply.get("mesh_leases", [])
            duration = reply.get("mesh_lease_seconds", 0)
            if not isinstance(leases, list) or len(leases) > MAX_PUBLICATIONS or type(duration) is not int or not 1 <= duration <= 20:
                raise ValueError("Invalid mesh lease duration or count")
            deadline = request_started + duration
            if deadline <= time.monotonic():
                raise ValueError("Expired response")
            wanted = {}
            ports = set()
            for lease in leases:
                validate_lease(lease, self.config, inventory)
                if lease["id"] in wanted or lease["port"] in ports:
                    raise ValueError("Duplicate mesh lease")
                wanted[lease["id"]] = lease
                ports.add(lease["port"])
            for k, worker in list(self.workers.items()):
                if k not in wanted or wanted[k] != worker.lease or not worker.renew(deadline):
                    worker.close()
                    del self.workers[k]
            for k, lease in wanted.items():
                if k not in self.workers:
                    self.workers[k] = Publication(self.config, lease, deadline)
        except (OSError, ValueError, KeyError, TypeError):
            self.clear()

    def clear(self):
        for worker in self.workers.values():
            worker.stop.set()
        for worker in self.workers.values():
            worker.close()
        self.workers.clear()
