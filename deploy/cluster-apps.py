#!/usr/bin/env python3
"""Opt-in namespace application connector. No remote shell or kubeconfig upload."""
import argparse
import base64
import getpass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# Load the adjacent trusted connector module, including when imported by tests.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cluster_app_mesh as mesh
import cluster_app_ux as ux
import cluster_app_ai as ai
import cluster_gpu as gpu
import cluster_app_service as service
import provision_pair as pair_state

NAME = re.compile(r"[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?\Z")
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z")
CREDENTIAL = re.compile(r"[A-Za-z0-9_-]{43}\Z")
IMAGE = re.compile(r"[a-z0-9][a-z0-9._:/-]{0,230}(?::[A-Za-z0-9._-]+|@sha256:[a-f0-9]{64})\Z")
UID = re.compile(r"[A-Za-z0-9-]{1,80}\Z")
ENV = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
PRESETS = {"memcached": (11211, 1000, ""), "nginx": (8080, 101, ""), "postgres": (5432, 999, "/var/lib/postgresql/data"),
           "redis": (6379, 999, "/data"),
           "rabbitmq": (5672, 999, "/var/lib/rabbitmq"),
           "mariadb": (3306, 999, "/var/lib/mysql"),
           "nats": (4222, 1000, ""), "custom": None}
REQUIRED = {"postgres": ["POSTGRES_PASSWORD"], "redis": ["REDIS_PASSWORD"],
            "rabbitmq": ["RABBITMQ_DEFAULT_USER", "RABBITMQ_DEFAULT_PASS"],
            "mariadb": ["MARIADB_ROOT_PASSWORD"]}
MANAGER = "app.kubernetes.io/managed-by"
OWNER = "tunnelbun.io/connector"
APP = "tunnelbun.io/application"
PRESET = "tunnelbun.io/preset"
STORAGE = "tunnelbun.io/storage-gib"
DEFAULT = Path.home() / ".config/tunnelbun/cluster-apps.json"


def integer(x, low, high):
    return type(x) is int and low <= x <= high


def clean(x, maxlen):
    return isinstance(x, str) and len(x.encode()) <= maxlen and not any(ord(c) < 32 or 127 <= ord(c) < 160 for c in x)


def origin(value):
    u = urllib.parse.urlsplit(value)
    if u.scheme != "https" or not u.hostname or u.username or u.password or u.path not in ("", "/") or u.query or u.fragment:
        raise ValueError("Expected a verified HTTPS origin")
    return value.rstrip("/")


def decode_ca(text):
    raw = base64.b64decode(text, validate=True)
    if len(raw) > 65536 or b"-----BEGIN CERTIFICATE-----" not in raw:
        raise ValueError("Invalid CA bundle")
    return raw.decode("ascii")


def validate_config(c):
    base = {"controller", "controller_ca", "id", "token", "cluster", "namespace", "api", "api_ca", "api_token", "admin_context"}
    mesh_fields = {"mesh_node", "mesh_ip", "mesh_interface"}
    optional = {"generate_credentials", "admin_kubeconfig", "cluster_uid"}
    if "cluster_uid" in c and not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", c["cluster_uid"]):
        raise ValueError("Invalid cluster UID")
    if set(c) - optional not in (base, base | mesh_fields):
        raise ValueError("Unexpected configuration fields")
    if "generate_credentials" in c and type(c["generate_credentials"]) is not bool:
        raise ValueError("Invalid credential capability")
    if "admin_kubeconfig" in c and (not isinstance(c["admin_kubeconfig"],str) or not Path(c["admin_kubeconfig"]).is_absolute()):
        raise ValueError("Invalid local kubeconfig path")
    for k in ("controller", "api"):
        origin(c[k])
    if not CREDENTIAL.fullmatch(c["id"]) or not CREDENTIAL.fullmatch(c["token"]):
        raise ValueError("Invalid connector credential")
    if not LABEL.fullmatch(c["cluster"]) or not NAME.fullmatch(c["namespace"]) or not c["namespace"].startswith("tb-"):
        raise ValueError("Invalid cluster label or namespace")
    if not clean(c["admin_context"], 200) or not c["admin_context"]:
        raise ValueError("Invalid Kubernetes context")
    if not isinstance(c["controller_ca"], str) or not Path(c["controller_ca"]).is_absolute():
        raise ValueError("Use an absolute controller CA path")
    decode_ca(c["api_ca"])
    if not clean(c["api_token"], 16384) or len(c["api_token"]) < 20:
        raise ValueError("Invalid Kubernetes credential")
    if mesh_fields <= set(c):
        if not re.fullmatch(r"[A-Za-z0-9_-]{22}", c["mesh_node"]) or not mesh.private_ip(c["mesh_ip"]) or not mesh.IFACE.fullmatch(c["mesh_interface"]):
            raise ValueError("Invalid mesh host binding")
    return c


def read_config(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        raise SetupError("Connector configuration not found. Create or connect the Kubernetes cluster first, then run the generated setup command with the same --config path. Do not renew an unregistered connector.") from None
    except OSError:
        raise SetupError("Connector configuration cannot be opened. Check ownership, permissions and that it is not a symlink.") from None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise SetupError("Connector configuration must be a private regular file owned by this user (chmod 600).")
        raw = f.read(131073)
        if len(raw) > 131072:
            raise ValueError("Configuration too large")
    try:
        return validate_config(json.loads(raw))
    except (ValueError, TypeError, KeyError, AttributeError):
        raise SetupError("Connector configuration is invalid. Verify the selected configuration locally; no credentials printed or changed.") from None


def write_config(path, c, replace=False):
    validate_config(c)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(path.name + ".new-" + os.urandom(8).hex())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(c, f)
            f.flush()
            os.fsync(f.fileno())
        if replace:
            os.replace(tmp, path)
        else:
            os.link(tmp, path, follow_symlinks=False)
        dirfd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        tmp.unlink(missing_ok=True)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class APIError(Exception):
    def __init__(self, status):
        self.status = status
        super().__init__("API status " + str(status))


class Client:
    def __init__(self, url, token, *, ca=None, ca_data=None):
        self.url, self.token = origin(url), token
        context = ssl.create_default_context(cafile=ca, cadata=ca_data)
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=context))

    def request(self, method, path, body=None, content_type="application/json"):
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError("Invalid API path")
        data = None if body is None else json.dumps(body, separators=(",", ":")).encode()
        headers = {"Authorization": "Bearer " + self.token, "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)
        try:
            with self.opener.open(req, timeout=12) as response:
                raw = response.read((2 << 20) + 1)
        except urllib.error.HTTPError as e:
            # Never log response bodies: they may include application env/credentials.
            e.close()
            raise APIError(e.code) from None
        if len(raw) > 2 << 20:
            raise ValueError("Oversized response")
        return json.loads(raw) if raw else {}


def validate_image(s):
    return isinstance(s, str) and len(s) <= 255 and IMAGE.fullmatch(s) and "//" not in s


def valid_array(a):
    return a is None or (isinstance(a, list) and len(a) <= 24 and all(clean(v, 512) for v in a))


def validate_spec(s):
    expected = {"name", "preset", "image", "port", "replicas", "cpu_milli", "memory_mib", "storage_gib", "gpu", "uid", "secret", "env", "command", "args"}
    if set(s) - {"credential_mode"} != expected or not NAME.fullmatch(s["name"]) or s["preset"] not in PRESETS or not validate_image(s["image"]):
        raise ValueError("Invalid application definition")
    for k, lo, hi in (("port", 1, 65535), ("replicas", 1, 8), ("cpu_milli", 100, 32000), ("memory_mib", 64, 65536), ("storage_gib", 0, 500), ("gpu", 0, 4), ("uid", 1, 65534)):
        if not integer(s[k], lo, hi):
            raise ValueError("Invalid resource bound")
    if (s["secret"] and not re.fullmatch(r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?",s["secret"])) or (s["preset"] in REQUIRED and not s["secret"]):
        raise ValueError("Required local Secret not configured")
    mode = s.get("credential_mode","")
    if mode not in ("","auto") or (mode=="auto" and (s["secret"]!=ux.secret_name(s["name"]) or not ux.official_image(s["preset"],s["image"]))):
        raise ValueError("Invalid generated credentials")
    if s["storage_gib"] and s["replicas"] != 1:
        raise ValueError("Persistent workloads support only one replica")
    if s["preset"] != "custom":
        port, uid, volume = PRESETS[s["preset"]]
        if s["port"] != port or s["uid"] != uid or bool(s["storage_gib"]) != bool(volume) or s["gpu"] or s["env"] or s["command"] or s["args"]:
            raise ValueError("Invalid template override")
    if not isinstance(s["env"], dict) or len(s["env"]) > 24 or any(not ENV.fullmatch(k) or not clean(v, 512) or any(x in k.upper() for x in ("PASSWORD", "TOKEN", "SECRET", "KEY")) for k, v in s["env"].items()):
        raise ValueError("Invalid non-secret environment")
    if not valid_array(s["command"]) or not valid_array(s["args"]):
        raise ValueError("Invalid command array")
    return s


def owner_label(connector):
    return hashlib.sha256(connector.encode()).hexdigest()[:32]


def labels(c, name, preset):
    return {MANAGER: "tunnelbun", OWNER: owner_label(c["id"]), APP: name, PRESET: preset}


def manifest(c, s):
    s = validate_spec(s)
    n, ns = "tb-" + s["name"], c["namespace"]
    l = labels(c, s["name"], s["preset"])
    selector = {MANAGER: l[MANAGER], OWNER: l[OWNER], APP: l[APP]}
    def meta():
        return {"name": n, "namespace": ns, "labels": dict(l), "annotations": {STORAGE: str(s["storage_gib"])}}
    env = [{"name": k, "value": v} for k, v in sorted(s["env"].items())]
    for key in REQUIRED.get(s["preset"], []):
        env.append({"name": key, "valueFrom": {"secretKeyRef": {"name": s["secret"], "key": key}}})
    if s["preset"] == "postgres":
        env.append({"name": "PGDATA", "value": "/var/lib/postgresql/data/pgdata"})
    limits = {"cpu": str(s["cpu_milli"]) + "m", "memory": str(s["memory_mib"]) + "Mi"}
    requests = {"cpu": str(min(s["cpu_milli"], 250)) + "m", "memory": str(min(s["memory_mib"], 256)) + "Mi"}
    if s["gpu"]:
        limits["nvidia.com/gpu"] = str(s["gpu"])
        requests["nvidia.com/gpu"] = str(s["gpu"])
    container = {
        "name": "app", "image": s["image"], "imagePullPolicy": "IfNotPresent",
        "ports": [{"name": "app", "containerPort": s["port"], "protocol": "TCP"}],
        "resources": {"limits": limits, "requests": requests},
        "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
        "readinessProbe": {"tcpSocket": {"port": "app"}, "initialDelaySeconds": 3, "periodSeconds": 5},
        "env": env,
    }
    if s["secret"]:
        # Dedicated namespace: all keys in this explicitly selected secret may
        # be consumed by the app. Connector itself cannot get/list Secrets.
        container["envFrom"] = [{"secretRef": {"name": s["secret"]}}]
    if s["preset"] == "redis":
        container["args"] = ["redis-server", "--appendonly", "yes", "--requirepass", "$(REDIS_PASSWORD)"]
    elif s["preset"] == "custom":
        if s["command"]:
            container["command"] = s["command"]
        if s["args"]:
            container["args"] = s["args"]
    pod = {
        "automountServiceAccountToken": False,
        "securityContext": {"runAsNonRoot": True, "runAsUser": s["uid"], "runAsGroup": s["uid"],
                            "fsGroup": s["uid"], "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [container],
    }
    objects = []
    if s["storage_gib"]:
        mount = PRESETS[s["preset"]][2] if s["preset"] != "custom" else "/data"
        container["volumeMounts"] = [{"name": "data", "mountPath": mount}]
        pod["volumes"] = [{"name": "data", "persistentVolumeClaim": {"claimName": n}}]
        objects.append({"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": meta(),
                        "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": str(s["storage_gib"]) + "Gi"}}}})
    objects.append({"apiVersion": "v1", "kind": "Service", "metadata": meta(),
                    "spec": {"type": "ClusterIP", "selector": selector,
                             "ports": [{"name": "app", "port": s["port"], "targetPort": "app", "protocol": "TCP"}]}})
    objects.append({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": meta(), "spec": {
        "replicas": s["replicas"], "selector": {"matchLabels": selector},
        "strategy": {"type": "Recreate"} if s["storage_gib"] else {"type": "RollingUpdate"},
        "template": {"metadata": {"labels": dict(l)}, "spec": pod}
    }})
    return objects


class Cluster:
    def __init__(self, c, client=None):
        self.c = c
        self.api = client or Client(c["api"], c["api_token"], ca_data=decode_ca(c["api_ca"]))
        ns = c["namespace"]
        self.paths = {"Deployment": "/apis/apps/v1/namespaces/" + ns + "/deployments",
                      "Service": "/api/v1/namespaces/" + ns + "/services",
                      "PersistentVolumeClaim": "/api/v1/namespaces/" + ns + "/persistentvolumeclaims"}

    def path(self, kind, name):
        if not NAME.fullmatch(name):
            raise ValueError("Invalid application name")
        return self.paths[kind] + "/tb-" + name

    def owned(self, obj, name):
        m = obj.get("metadata", {})
        l = m.get("labels", {})
        return m.get("namespace") == self.c["namespace"] and m.get("name") == "tb-" + name and l.get(MANAGER) == "tunnelbun" and l.get(OWNER) == owner_label(self.c["id"]) and l.get(APP) == name

    def get(self, kind, name, missing=False):
        try:
            obj = self.api.request("GET", self.path(kind, name))
        except APIError as e:
            if missing and e.status == 404:
                return None
            raise
        if not self.owned(obj, name):
            raise ValueError("Existing resource is not owned by this connector")
        return obj

    def inventory(self):
        selector = urllib.parse.urlencode({"labelSelector": MANAGER + "=tunnelbun," + OWNER + "=" + owner_label(self.c["id"]), "limit": "40"})
        deployments = self.api.request("GET", self.paths["Deployment"] + "?" + selector)
        services = self.api.request("GET", self.paths["Service"] + "?" + selector)
        if deployments.get("metadata", {}).get("continue") or services.get("metadata", {}).get("continue"):
            raise ValueError("Inventory exceeds connector bounds")
        svc = {o["metadata"]["name"]: o for o in services.get("items", [])}
        out = []
        for o in deployments.get("items", []):
            m, spec = o["metadata"], o["spec"]
            l = m["labels"]
            name = l[APP]
            if not NAME.fullmatch(name) or not self.owned(o, name) or l[PRESET] not in PRESETS:
                raise ValueError("Invalid managed resource")
            containers = spec["template"]["spec"]["containers"]
            if len(containers) != 1 or containers[0]["name"] != "app":
                raise ValueError("Managed application has changed outside Tunnelbun")
            ctr = containers[0]
            port = ctr["ports"][0]["containerPort"]
            service = svc.get("tb-" + name, {})
            service_spec = service.get("spec", {})
            expected_selector = {MANAGER: "tunnelbun", OWNER: owner_label(self.c["id"]), APP: name}
            service_ok = (self.owned(service, name) and service_spec.get("type") == "ClusterIP"
                          and not service_spec.get("externalIPs") and service_spec.get("selector") == expected_selector
                          and any(p.get("port") == port and p.get("targetPort") == "app" for p in service_spec.get("ports", [])))
            replicas = spec.get("replicas", 1)
            status = o.get("status", {})
            storage = int(m.get("annotations", {}).get(STORAGE, "0"))
            ready = min(replicas, status.get("readyReplicas", 0)) if status.get("observedGeneration") == m.get("generation") else 0
            secret = next((x.get("secretRef",{}).get("name","") for x in ctr.get("envFrom",[]) if x.get("secretRef")), "")
            if not re.fullmatch(r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", secret):
                secret = ""
            out.append({"name": name, "preset": l[PRESET], "image": ctr["image"], "uid": m["uid"], "port": port,
                        "replicas": replicas, "ready": ready, "storage_gib": storage, "service": service_ok,
                        "secret": secret})
        if len(out) > 32:
            raise ValueError("Too many applications")
        return out

    def create(self, job):
        spec = validate_spec(job["spec"])
        if spec["name"] != job["name"]:
            raise ValueError("Application name mismatch")
        objects = manifest(self.c, spec)
        # Refuse collisions, including retained PVCs. Never adopt or overwrite.
        for obj in objects:
            if self.get(obj["kind"], job["name"], missing=True) is not None:
                raise ValueError("Resource already exists; resolve it locally")
        generated = None
        secret_path = "/api/v1/namespaces/" + self.c["namespace"] + "/secrets"
        if spec.get("credential_mode") == "auto":
            if not self.c.get("generate_credentials"):
                raise ValueError("Generated credentials not enabled locally")
            generated = ux.generated_secret(self.c["namespace"],spec,labels(self.c,spec["name"],spec["preset"]))
            self.api.request("POST",secret_path+"?dryRun=All",generated)
        for obj in objects:
            admitted = self.api.request("POST", self.paths[obj["kind"]] + "?dryRun=All", obj)
            if obj["kind"] == "PersistentVolumeClaim" and admitted.get("kind") == "PersistentVolumeClaim" and not admitted.get("spec", {}).get("storageClassName"):
                raise ux.DiagnosticError("storage")
        if generated is not None:
            # Create-only; a 409 never overwrites or adopts a retained secret.
            self.api.request("POST",secret_path,generated)
        for obj in objects:
            self.api.request("POST", self.paths[obj["kind"]], obj)

    def change(self, job):
        action, name = job["action"], job["name"]
        d = self.get("Deployment", name)
        m = d["metadata"]
        if m["uid"] != job["uid"]:
            raise ValueError("Deployment identity changed")
        if action == "delete":
            service = self.get("Service", name, missing=True)
            for kind, obj in (("Service", service), ("Deployment", d)):
                if obj is None:
                    continue
                meta = obj["metadata"]
                self.api.request("DELETE", self.path(kind, name),
                                 {"apiVersion": "v1", "kind": "DeleteOptions",
                                  "preconditions": {"uid": meta["uid"], "resourceVersion": meta["resourceVersion"]}})
            return
        patch = [{"op": "test", "path": "/metadata/uid", "value": m["uid"]},
                 {"op": "test", "path": "/metadata/resourceVersion", "value": m["resourceVersion"]}]
        if action == "scale":
            replicas = job["replicas"]
            if not integer(replicas, 0, 8) or (int(m.get("annotations", {}).get(STORAGE, "0")) and replicas > 1):
                raise ValueError("Replica limit exceeded")
            patch.append({"op": "add", "path": "/spec/replicas", "value": replicas})
        elif action == "image":
            if not validate_image(job["image"]) or len(d["spec"]["template"]["spec"]["containers"]) != 1 or d["spec"]["template"]["spec"]["containers"][0]["name"] != "app":
                raise ValueError("Invalid image update")
            patch.append({"op": "replace", "path": "/spec/template/spec/containers/0/image", "value": job["image"]})
        elif action == "restart":
            meta = d["spec"]["template"]["metadata"]
            if not meta.get("annotations"):
                patch.append({"op": "add", "path": "/spec/template/metadata/annotations", "value": {}})
            patch.append({"op": "add", "path": "/spec/template/metadata/annotations/tunnelbun.io~1restart", "value": job["id"]})
        else:
            raise ValueError("Unsupported application operation")
        self.api.request("PATCH", self.path("Deployment", name) + "?dryRun=All", patch, "application/json-patch+json")
        self.api.request("PATCH", self.path("Deployment", name), patch, "application/json-patch+json")

    def execute(self, job):
        if not isinstance(job, dict) or not CREDENTIAL.fullmatch(job["id"]) or not NAME.fullmatch(job["name"]):
            raise ValueError("Invalid operation envelope")
        if set(job) - {"id", "action", "name", "uid", "spec", "replicas", "image"}:
            raise ValueError("Unsupported operation fields")
        if job["action"] == "create":
            self.create(job)
        elif job["action"] in ("scale", "image", "restart", "delete") and UID.fullmatch(job["uid"]):
            self.change(job)
        else:
            raise ValueError("Unsupported operation")


class SetupError(Exception):
    """Operator-facing message constructed only from fixed local strings."""


class AuthorizationError(SetupError):
    """A verified controller registration could not be authorised."""


def kubectl(context, *args, objects=None):
    raw = None if objects is None else json.dumps(objects).encode()
    p = subprocess.run(["kubectl", "--context", context, *args], input=raw, capture_output=True, timeout=30)
    if p.returncode:
        raise SetupError("kubectl failed during " + ("creation of " + objects["kind"] if objects else " ".join(args[:1])) + "; check your context and permissions")
    return p.stdout


def bootstrap_objects(ns):
    control = ns + "-control"
    restrict = {"pod-security.kubernetes.io/enforce": "restricted", "pod-security.kubernetes.io/enforce-version": "latest"}
    return [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns, "labels": restrict}},
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": control, "labels": restrict}},
        {"apiVersion": "v1", "kind": "ResourceQuota", "metadata": {"name": "tunnelbun-apps", "namespace": ns},
         "spec": {"hard": {"pods": "64", "count/deployments.apps": "32", "services": "32", "persistentvolumeclaims": "32", "secrets": "64",
                           "requests.cpu": "32", "limits.cpu": "64", "requests.memory": "64Gi", "limits.memory": "128Gi", "requests.storage": "500Gi"}}},
        {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "namespace-ingress", "namespace": ns},
         "spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{"from": [{"podSelector": {}}]}]}},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "connector", "namespace": control}, "automountServiceAccountToken": False},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "connector", "namespace": ns}, "rules": [
            {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["get", "list", "create", "patch", "delete"]},
            {"apiGroups": [""], "resources": ["services"], "verbs": ["get", "list", "create", "delete"]},
            {"apiGroups": [""], "resources": ["persistentvolumeclaims"], "verbs": ["get", "list", "create"]},
        ]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": "connector", "namespace": ns},
         "subjects": [{"kind": "ServiceAccount", "name": "connector", "namespace": control}],
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "connector"}},
    ]


def cluster_details(context):
    view = json.loads(kubectl(context, "config", "view", "--minify", "--flatten", "--raw", "-o", "json"))
    clusters = view.get("clusters", [])
    if len(clusters) != 1:
        raise SetupError("Expected exactly one Kubernetes cluster")
    cluster = clusters[0]["cluster"]
    if cluster.get("insecure-skip-tls-verify") or cluster.get("tls-server-name") or cluster.get("proxy-url"):
        raise SetupError("Use a directly reachable verified Kubernetes API")
    return origin(cluster["server"]), cluster["certificate-authority-data"]


def resolve_config(path=None, connector_id="", context="", required=True):
    """Select by credential identity, not by whichever context is current."""
    if connector_id and not CREDENTIAL.fullmatch(connector_id):
        raise SetupError("Invalid connector ID")
    if path is not None:
        path = path.expanduser()
        if path.exists() or path.is_symlink():
            c = read_config(path)
            if connector_id and c["id"] != connector_id:
                raise SetupError("Configuration belongs to a different connector")
            if context and c["admin_context"] != context:
                raise SetupError("Configuration belongs to a different Kubernetes context")
            return path
        if required:
            read_config(path)
        return path
    candidates = sorted(set(DEFAULT.parent.glob("cluster-*.json")) | ({DEFAULT} if DEFAULT.exists() or DEFAULT.is_symlink() else set()))
    matches = []
    for candidate in candidates:
        c = read_config(candidate)
        if (not connector_id or c["id"] == connector_id) and (not context or c["admin_context"] == context):
            matches.append(candidate)
    if len(matches) > 1:
        raise SetupError("Multiple connector configurations match. Select the exact --config or --connector-id from the dashboard.")
    if matches:
        return matches[0]
    if required:
        raise SetupError("No matching connector configuration. Run the setup command for this connection first.")
    return None


def available_namespace(context):
    for i in range(1, 100):
        ns = "tb-apps" if i == 1 else "tb-apps-" + str(i)
        if namespace_available(context, ns):
            return ns
    raise SetupError("No available dedicated namespace; choose a namespace manually.")


def namespace_available(context, ns):
    return all(not kubectl(context, "get", "namespace", name, "--ignore-not-found", "-o", "name").strip()
               for name in (ns, ns + "-control"))


class SetupProgress:
    """Report only a fixed phase and state via the verified, scoped controller API."""
    def __init__(self, client, cid):
        self.client = client
        self.path = "/api/v1/cluster-connectors/" + cid + "/setup"
        self.phase = "authorize"

    def update(self, phase, status="running", required=False):
        self.phase = phase
        try:
            self.client.request("POST", self.path, {"phase": phase, "status": status})
        except (APIError, OSError, ValueError):
            if required:
                raise
            # Reporting is not a dependency of local mutations after authentication.
            print("Setup progress could not be reported; check this terminal.", file=sys.stderr)


def authorize_setup(progress, phase="authorize"):
    try:
        progress.update(phase, required=True)
    except APIError as e:
        if e.status in (401, 403):
            raise AuthorizationError("Controller rejected the connector registration. Verify the exact connector ID and token from Tunnelbun; revoke an unused registration only if you lost its token.") from None
        if e.status == 404:
            raise AuthorizationError("The controller does not support this setup workflow. Update the controller and local scripts from the same release.") from None
        if e.status == 429:
            raise AuthorizationError("Too many setup requests. Wait a minute and retry this connection.") from None
        raise AuthorizationError("Controller setup check failed. Verify it is running and retry the same connection.") from None
    except (OSError, ValueError):
        raise AuthorizationError("Cannot reach or verify the Tunnelbun HTTPS controller. Check its address and locally trusted public CA file.") from None


def setup(path=None, context_hint="", kubeconfig="", gpu_inventory=False, connector_id="", controller_hint="", guided=False, *, browser_token=None, browser_ca=None):
    # Browser callers are approved by the authenticated loopback helper. No
    # prompts, raw shell commands or controller-selected resources are accepted.
    browser = browser_token is not None
    if browser and (not guided or not context_hint or not connector_id or not controller_hint or not browser_ca):
        raise SetupError("Choose a context and verify the registration and public CA in local setup.")
    if not kubeconfig and os.environ.get("KUBECONFIG") and os.pathsep not in os.environ["KUBECONFIG"]:
        kubeconfig = os.environ["KUBECONFIG"]
    if not kubeconfig and not os.environ.get("KUBECONFIG") and (Path.home()/".kube/config").is_file():
        kubeconfig = str(Path.home()/".kube/config")
    if kubeconfig:
        kubeconfig = str(Path(kubeconfig).expanduser().resolve(strict=True))
        os.environ["KUBECONFIG"] = kubeconfig
    if connector_id and not CREDENTIAL.fullmatch(connector_id):
        raise SetupError("Invalid connector ID")
    if path is not None and (path.exists() or path.is_symlink()):
        raise SetupError("Configuration already exists. Use this connection's doctor or run command.")
    if connector_id and resolve_config(None, connector_id, required=False):
        raise SetupError("This connector is already configured. Use its doctor or run command.")
    contexts = subprocess.run(["kubectl", "config", "get-contexts", "-o", "name"], check=True, capture_output=True, text=True, timeout=15).stdout.splitlines()
    current = subprocess.run(["kubectl", "config", "current-context"], capture_output=True, text=True, timeout=10).stdout.strip()
    if not contexts:
        raise SetupError("No Kubernetes contexts found. Create or connect a cluster first.")
    if context_hint:
        context = context_hint
    elif len(contexts) == 1:
        context = contexts[0]
    else:
        for i, name in enumerate(contexts, 1):
            print(f"{i}. {name}" + (" (current)" if name == current else ""))
        answer = input("Choose Kubernetes context by number or name: ").strip()
        context = contexts[int(answer)-1] if answer.isdecimal() and 1 <= int(answer) <= len(contexts) else answer
    if context not in contexts:
        raise SetupError("Selected Kubernetes context not found. Check the selected kubeconfig.")
    api, api_ca = cluster_details(context)
    suggested = context if LABEL.fullmatch(context) else "cluster"
    label = suggested if guided else (input("Cluster display label [" + suggested + "]: ").strip() or suggested)
    suggested_ns = ("tb-" + hashlib.sha256(connector_id.encode()).hexdigest()[:24]) if browser else available_namespace(context)
    while True:
        ns = suggested_ns if guided else (input("New dedicated namespace [" + suggested_ns + "]: ").strip() or suggested_ns)
        if NAME.fullmatch(ns) and ns.startswith("tb-") and (browser or namespace_available(context, ns)):
            break
        if guided:
            raise SetupError("The suggested namespace was claimed by another process. Retry this connection.")
        print("Choose an unused tb- namespace. Neither it nor its -control namespace may already exist.")
    controller = origin(controller_hint) if controller_hint else input("Tunnelbun HTTPS origin: ").strip()
    print("Controller:", controller)
    default_ca = "/usr/local/share/tunnelbun/ca.crt"
    ca_input = browser_ca if browser else (default_ca if guided and Path(default_ca).is_file() else (input("Verified Tunnelbun public CA file ["+default_ca+"]: ").strip() or default_ca))
    try:
        ca = str(Path(ca_input).expanduser().resolve(strict=True))
        if not Path(ca).is_file():
            raise OSError()
    except (OSError, ValueError):
        raise SetupError("Controller CA file was not found. Use the verified Tunnelbun public CA file on this computer, then retry.") from None
    print("Controller CA:", ca)
    cid = connector_id or input("Connector ID: ").strip()
    if not CREDENTIAL.fullmatch(cid):
        raise SetupError("Invalid connector ID")
    if resolve_config(None, cid, required=False):
        raise SetupError("This connector is already configured. Use its doctor or run command.")
    path = path or DEFAULT.parent / ("cluster-" + cid + ".json")
    if path.exists() or path.is_symlink():
        raise SetupError("Configuration already exists. Use this connection's doctor or run command.")
    token = browser_token if browser else getpass.getpass("Connector token: ").strip()
    if not CREDENTIAL.fullmatch(token):
        raise SetupError("Enter the 43-character connector token shown at registration, not the connector ID.")
    c = {"controller": controller, "controller_ca": ca, "id": cid, "token": token, "cluster": label,
         "namespace": ns, "api": api, "api_ca": api_ca, "api_token": "temporary-not-a-real-token", "admin_context": context}
    record_cluster_uid(c, context)
    c["generate_credentials"]=True
    if kubeconfig: c["admin_kubeconfig"]=kubeconfig
    validate_config(c)
    try:
        ctl = Client(controller, token, ca=ca)
    except (OSError, ValueError):
        raise SetupError("Could not load the verified controller CA. Check its certificate format and retry.") from None
    progress = SetupProgress(ctl, cid)
    # Authenticate before any Kubernetes changes. Unlike a live inventory poll,
    # setup reporting never binds the connector to a not-yet-created namespace.
    authorize_setup(progress)
    try:
        print("Create dedicated namespaces", ns, "and", ns + "-control", "in", context)
        print("Create restricted workload permissions and local renewable credentials.")
        if guided and gpu_inventory:
            print("Also grant read-only GPU node inventory (no workload or admin privileges).")
        if not browser and input("Type " + ns + " to approve these changes: ").strip() != ns:
            progress.update("authorize", "declined")
            raise SetupError("Setup cancelled")
        if browser:
            receipt = setup_receipt(path, c, gpu_inventory)
            complete_setup(path, c, gpu_inventory, guided, progress, receipt=receipt)
            setup_receipt_path(path).unlink(missing_ok=True)
        else:
            complete_setup(path, c, gpu_inventory, guided, progress)
    except BaseException:
        # A decline is reported separately; other failures remain visible without
        # sending any exception strings or Kubernetes output.
        if progress.phase != "authorize":
            progress.update(progress.phase, "failed")
        raise
    return path


def setup_receipt_path(path):
    # Do not overlap the cluster-*.json credential discovery glob.
    return path.with_name("setup-"+path.name)


def setup_receipt(path, c, gpu_inventory):
    """Private metadata written before any create; no tokens or CA contents."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.parent.is_symlink() or path.parent.stat().st_uid != os.getuid() or path.parent.stat().st_mode & 0o077:
        raise SetupError("Setup receipt directory must be private")
    receipt_path = setup_receipt_path(path)
    expected = {"id": c["id"], "controller": c["controller"], "context": c["admin_context"],
                "namespace": c["namespace"], "gpu": bool(gpu_inventory),
                "cluster": hashlib.sha256((c["api"]+"\n"+c["api_ca"]).encode()).hexdigest()}
    value = pair_state.read_private(receipt_path)
    if value:
        nonce = value.get("nonce", "")
        if not isinstance(nonce,str) or not re.fullmatch(r"[a-f0-9]{64}", nonce) or value != dict(expected, nonce=nonce):
            raise SetupError("Interrupted setup belongs to a different cluster or options; restore its original selection")
        return nonce
    nonce = secrets.token_hex(32)
    pair_state.write_private(receipt_path, dict(expected, nonce=nonce))
    return nonce


def create_or_resume(context, obj, nonce):
    """Only reuse resources marked by this local receipt and matching the fixed manifest.
    Never patch or adopt pre-existing resources. RBAC lists are compared exactly.
    """
    metadata = obj["metadata"]
    marker = "tunnelbun.io/setup-receipt"
    metadata.setdefault("annotations", {})[marker] = nonce
    args = []
    if metadata.get("namespace"):
        args = ["-n", metadata["namespace"]]
    raw = kubectl(context, *args, "get", obj["kind"].lower(), metadata["name"], "--ignore-not-found", "-o", "json")
    if not raw.strip():
        kubectl(context, "create", "-f", "-", objects=obj)
        return
    existing = json.loads(raw)
    meta = existing.get("metadata", {})
    if (meta.get("annotations", {}).get(marker) != nonce or meta.get("deletionTimestamp")
            or (obj["kind"] == "ClusterRole" and "aggregationRule" in existing)
            or meta.get("name") != metadata["name"]
            or meta.get("namespace", "") != metadata.get("namespace", "")
            or any(meta.get("labels", {}).get(k) != v for k,v in metadata.get("labels", {}).items())
            or any(existing.get(k) != v for k,v in obj.items() if k not in ("apiVersion","kind","metadata"))):
        raise SetupError("Existing setup resource differs from private receipt; inspect locally, no resources were modified")


def complete_setup(path, c, gpu_inventory, guided, progress, *, receipt=None):
    context, ns = c["admin_context"], c["namespace"]
    progress.update("namespace", required=bool(receipt))
    # Refuse existing namespaces; never silently grant privileges in a shared namespace.
    if not receipt and not namespace_available(context, ns):
        raise SetupError("Existing namespace refused; retry using an unused dedicated namespace")
    def create(obj):
        if receipt:
            progress.update("namespace", required=True)
            create_or_resume(context,obj,receipt)
        else:
            kubectl(context,"create","-f","-",objects=obj)
    for obj in bootstrap_objects(ns) + ux.credential_objects(ns):
        create(obj)
    if gpu_inventory:
        if not guided:
            print("Optional GPU readiness reporting grants the connector read-only node listing.")
        if guided or input("Type ENABLE GPU REPORTING to grant permission: ").strip() == "ENABLE GPU REPORTING":
            for obj in gpu.inventory_objects(ns):
                create(obj)
        else:
            print("GPU reporting not enabled; you can enable it later from GPU setup.")
    progress.update("policy", required=bool(receipt))
    # Server-side dry-run only: confirm restricted Pod Security admission
    # actually rejects an intentionally privileged pod in the new namespace.
    probe = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "tunnelbun-policy-probe", "namespace": ns},
             "spec": {"containers": [{"name": "probe", "image": "busybox:1", "securityContext": {"privileged": True}, "resources": {"requests": {"cpu": "100m", "memory": "64Mi"}, "limits": {"cpu": "100m", "memory": "64Mi"}}}]}}
    denied = subprocess.run(["kubectl", "--context", context, "create", "--dry-run=server", "-f", "-"],
                            input=json.dumps(probe).encode(), capture_output=True, timeout=30)
    if denied.returncode == 0 or b"violates PodSecurity" not in denied.stderr:
        raise SetupError("Could not verify restricted Pod Security admission; inspect namespace locally")
    progress.update("credentials", required=bool(receipt))
    c["api_token"] = kubectl(context, "-n", ns + "-control", "create", "token", "connector", "--duration=24h").decode().strip()
    write_config(path, c)
    print("Connector configuration written to", path)
    print("Kubernetes token is time-limited; use renew before expiry.")
    # Check the new scoped credential immediately, without dispatching jobs.
    try:
        Cluster(c).inventory()
        print("Scoped Kubernetes inventory is working. Start the connector to deploy applications.")
    except (APIError,OSError,ValueError,KeyError,TypeError) as e:
        print(ux.MESSAGES[ux.error_code(e)],file=sys.stderr)
        progress.update("configured", "failed")
        raise SetupError("Connector configuration was saved, but its scoped inventory check failed. Resume this same connection after fixing the local check.") from None
    progress.update("configured", "complete")


def use_admin_config(c):
    if c.get("admin_kubeconfig"):
        os.environ["KUBECONFIG"]=c["admin_kubeconfig"]

def record_cluster_uid(c, context):
    try:
        uid = json.loads(kubectl(context, "get", "namespace", "kube-system", "-o", "json"))["metadata"]["uid"]
    except (SetupError, OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
        return
    if not isinstance(uid, str) or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", uid):
        return
    if c.get("cluster_uid") and c["cluster_uid"] != uid:
        raise SetupError("Cluster UID changed; review locally")
    c["cluster_uid"] = uid

def renew(path):
    c = read_config(path)
    use_admin_config(c)
    api, ca = cluster_details(c["admin_context"])
    if api != c["api"] or ca != c["api_ca"]:
        raise SetupError("Cluster identity changed; review locally")
    record_cluster_uid(c, c["admin_context"])
    c["api_token"] = kubectl(c["admin_context"], "-n", c["namespace"] + "-control", "create", "token", "connector", "--duration=24h").decode().strip()
    write_config(path, c, replace=True)
    print("Renewed local Kubernetes credential.")



def renew_locked(path):
    lock = os.open(str(path)+".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SetupError("Stop the running connector before manual renewal.") from None
        renew(path)
    finally:
        os.close(lock)


def configure_mesh(path, enable):
    c = read_config(path)
    use_admin_config(c)
    api, ca = cluster_details(c["admin_context"])
    if api != c["api"] or ca != c["api_ca"]:
        raise SetupError("Cluster identity changed; review locally")
    ns = c["namespace"]
    if enable:
        c["mesh_node"] = input("Enrolled host device ID (from Applications): ").strip()
        c["mesh_ip"] = input("Host overlay IPv4 address: ").strip()
        c["mesh_interface"] = input("Active WireGuard interface [bun0]: ").strip() or "bun0"
        validate_config(c)
        mesh.interface_index(c["mesh_interface"], c["mesh_ip"])
        print("Grant namespace-scoped Pod read and port-forward access to the existing connector.")
        if input("Type the application namespace to proceed: ").strip() != ns:
            raise SetupError("Mesh setup cancelled")
        for obj in mesh.mesh_role_objects(ns):
            kubectl(c["admin_context"], "apply", "-f", "-", objects=obj)
        write_config(path, c, replace=True)
        print("Mesh access enabled locally. Run the connector and publish individual applications in the dashboard.")
    else:
        for key in ("mesh_node", "mesh_ip", "mesh_interface"):
            c.pop(key, None)
        write_config(path, c, replace=True)
        for kind in ("rolebinding", "role"):
            kubectl(c["admin_context"], "-n", ns, "delete", kind, "connector-mesh", "--ignore-not-found")
        print("Mesh access disabled and port-forward RBAC removed. Restart the connector.")


def enable_credentials(path, *, browser_approved=False):
    c=read_config(path)
    use_admin_config(c)
    api,ca=cluster_details(c["admin_context"])
    if api!=c["api"] or ca!=c["api_ca"]:
        raise SetupError("Cluster identity changed; review locally")
    print("Grant create-only access to Secrets in",c["namespace"])
    if not browser_approved and input("Type the namespace to confirm: ").strip()!=c["namespace"]:
        raise SetupError("Credential setup cancelled")
    for obj in ux.credential_objects(c["namespace"]):
        kubectl(c["admin_context"],"apply","-f","-",objects=obj)
    c["generate_credentials"]=True
    write_config(path,c,replace=True)
    print("Generated credentials enabled. Restart the connector.")

def doctor_code(path):
    c=read_config(path)
    d=ux.diagnostic(c)
    print("Kubernetes context:",d["context"])
    print("API endpoint:",d["endpoint"])
    print("Namespace:",c["namespace"])
    print("Token expiry hint:",time.strftime("%Y-%m-%d %H:%M:%S UTC",time.gmtime(d["expiry"])) if d["expiry"] else "unknown")
    print("Automatic credentials:", "enabled" if d["generate_credentials"] else "not enabled")
    try:
        inventory=Cluster(c).inventory()
        print("Kubernetes inventory OK:",len(inventory),"applications")
    except (APIError,OSError,ValueError,KeyError,TypeError,ux.DiagnosticError) as e:
        code = ux.error_code(e)
        print(ux.MESSAGES[code],file=sys.stderr)
        return code
    return ""

def doctor(path):
    return doctor_code(path) == ""

def run(path, once=False, managed=False):
    lock = os.open(str(path)+".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SetupError("This connector is already running. Refresh its status in Tunnelbun.") from None
        run_locked(path, once, managed)
    finally:
        os.close(lock)

def run_locked(path, once=False, managed=False):
    c = read_config(path)
    controller = Client(c["controller"], c["token"], ca=c["controller_ca"])
    try:
        cluster = Cluster(c)
    except (OSError, ValueError, TypeError) as e:
        code = ux.error_code(e)
        controller.request("POST", "/api/v1/cluster-connectors/" + c["id"] + "/poll",
                           {"cluster":c["cluster"],"namespace":c["namespace"],"apps":[],"healthy":False,"diagnostic":ux.diagnostic(c,code)})
        raise SetupError(ux.MESSAGES[code]) from None
    runtime = mesh.MeshRuntime(c if not once else {})
    try:
        run_poll_loop(c, cluster, controller, runtime, once, path if managed else None)
    finally:
        runtime.clear()


def run_poll_loop(c, cluster, controller, runtime, once=False, managed_path=None):
    result = None
    ai_result, ai_watches = None, []
    gpu_report, gpu_checked = {}, 0
    next_renewal = 0
    while True:
        if managed_path is not None and time.monotonic() >= next_renewal:
            next_renewal = time.monotonic() + 300
            expiry = ux.expiry_hint(c["api_token"])
            if expiry and expiry - time.time() < 3600:
                try:
                    renew(managed_path)
                    updated = read_config(managed_path)
                    cluster = Cluster(updated)
                    c = updated
                except (SetupError, OSError, ValueError, subprocess.SubprocessError):
                    print("Automatic credential renewal failed; check local cluster access.", file=sys.stderr)
        try:
            apps = cluster.inventory()
            healthy = True
            code = ""
        except (APIError, OSError, ValueError, KeyError, TypeError, ux.DiagnosticError) as e:
            apps, healthy = [], False
            runtime.clear()
            code=ux.error_code(e)
            print(ux.MESSAGES[code],file=sys.stderr)
        try:
            report = runtime.report()
            if healthy:
                if not gpu_report or time.monotonic() - gpu_checked >= 30:
                    gpu_report, gpu_checked = gpu.inventory(cluster.api), time.monotonic()
                report["gpu_inventory"] = gpu_report
            else:
                gpu_report = {}
            if healthy and ai_watches:
                report["ai_status"] = [ai.status(cluster.api, ns) for ns in ai_watches]
            if ai_result is not None:
                report["ai_result"] = ai_result
            started = time.monotonic()
            reply = controller.request("POST", "/api/v1/cluster-connectors/" + c["id"] + "/poll",
                                       {"cluster": c["cluster"], "namespace": c["namespace"], "apps": apps, "healthy": healthy, "result": result, "diagnostic":ux.diagnostic(c,code), **report})
            result = None
            ai_result = None
            if reply.get("cluster") != c["cluster"] or reply.get("namespace") != c["namespace"]:
                raise ValueError("Controller scope mismatch")
            if healthy:
                runtime.sync(reply, apps, started)
            else:
                runtime.clear()
            job = reply.get("job")
            if job is not None:
                if not healthy:
                    raise ValueError("Refusing operation with unavailable inventory")
                status = "failed"
                failure=""
                try:
                    cluster.execute(job)
                    status = "applied"
                except (APIError, OSError, ValueError, KeyError, TypeError, ux.DiagnosticError) as e:
                    # Never emit application-supplied command/env or API error details.
                    failure=ux.error_code(e)
                    print(ux.MESSAGES[failure], file=sys.stderr)
                result = {"id": job["id"], "status": status, "code":failure}
            ai_watches = ai.names(reply.get("ai_watch", []), c)
            ai_job = reply.get("ai_job")
            if ai_job is not None:
                status="failed"
                try:
                    if not healthy:
                        raise ValueError("Unavailable cluster")
                    ai.execute(cluster.api, ai_job, ai_watches)
                    status="applied"
                except (APIError, OSError, ValueError, KeyError, TypeError):
                    print("AI lifecycle operation failed; inspect local resources.",file=sys.stderr)
                ai_result={"id":ai_job["id"],"status":status}
            if once and result is None and ai_result is None:
                return
        except APIError as e:
            runtime.clear()
            if e.status in (401, 403, 409):
                raise ValueError("Connector revoked or scope mismatch") from None
            print("Controller temporarily unavailable; not executing new operations.", file=sys.stderr)
        except (OSError, ValueError, KeyError, TypeError):
            runtime.clear()
            print("Controller sync failed; not executing new operations.", file=sys.stderr)
        if once and result is None and ai_result is None:
            return
        time.sleep(5)


def refresh_services():
    """Reload only this checkout's unchanged, previously approved user units."""
    root = Path.home() / ".config/systemd/user"
    paths = sorted(set(DEFAULT.parent.glob("cluster-*.json")) |
                   ({DEFAULT} if DEFAULT.exists() else set()))
    failed = False
    for path in paths:
        try:
            c = read_config(path)
            unit = root / service.unit_name(c["id"])
            if unit.is_symlink() or not unit.is_file():
                continue
            info = unit.stat()
            if info.st_uid != os.getuid() or info.st_mode & 0o022:
                continue
            # Never start, replace or enable an unrelated/custom service.
            if unit.read_text() != service.unit_text(Path(__file__).resolve(), path.resolve()):
                continue
            loaded = subprocess.run(["systemctl", "--user", "show", unit.name,
                                     "-p", "FragmentPath", "--value"],
                                    capture_output=True, text=True, timeout=10)
            if loaded.returncode or loaded.stdout.strip() != str(unit.resolve()):
                failed = True
                continue
            service.systemctl("try-restart", unit.name)
            print("Refreshed the previously authorised connector service (if running).")
        except (SetupError, OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            failed = True
    if failed:
        print("Some local connector services could not be refreshed. Use the existing connection's local service repair if status stays stale.", file=sys.stderr)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, default=None)
    p.add_argument("--connector-id", default="", help="Exact connector ID from the dashboard")
    p.add_argument("--controller", default="", help="Verified Tunnelbun HTTPS origin for setup")
    p.add_argument("--context",default="",help="Kubernetes context for setup or selection")
    p.add_argument("--kubeconfig",default="",help="Dedicated local admin kubeconfig for setup")
    p.add_argument("--gpu-inventory", action="store_true", help="Offer read-only GPU node inventory permission during setup")
    p.add_argument("--guided", action="store_true", help="Use recommended namespace and label; review locally before creating resources")
    p.add_argument("action", choices=["setup", "connect", "renew", "run", "once", "doctor", "enable-credentials", "enable-mesh", "disable-mesh", "managed-run", "start-service", "stop-service", "refresh-services"])
    a = p.parse_args()
    if os.geteuid() == 0:
        p.error("Run as your normal Kubernetes management user, not root")
    if a.action == "refresh-services":
        refresh_services()
        return
    if a.action == "setup":
        setup(a.config, a.context, a.kubeconfig, a.gpu_inventory, a.connector_id, a.controller, a.guided)
        return
    if a.action == "connect":
        if not a.connector_id:
            p.error("connect requires --connector-id from the dashboard")
        path = resolve_config(a.config, a.connector_id, a.context, required=False)
        if path is None or not path.exists():
            path = setup(a.config, a.context, a.kubeconfig, a.gpu_inventory, a.connector_id, a.controller, a.guided)
        c = read_config(path)
        if a.controller and origin(a.controller) != origin(c["controller"]):
            raise SetupError("Configuration belongs to a different controller")
        progress = SetupProgress(Client(c["controller"], c["token"], ca=c["controller_ca"]), c["id"])
        if not doctor(path):
            progress.update("configured", "failed")
            raise SetupError("Connection needs repair; review diagnostics before restarting.")
        if input("Start a persistent local user service (including automatic Kubernetes credential renewal)? [Y/n]: ").strip().lower() in ("", "y", "yes"):
            authorize_setup(progress, "service")
            try:
                service.install(c["id"], Path(__file__), path)
            except BaseException:
                progress.update("service", "failed")
                raise
            progress.update("service", "complete")
            print("Connector service started. Return to Tunnelbun to check its status. The terminal can be closed.")
        elif a.guided:
            progress.update("service", "declined")
            raise SetupError("Connector is configured but not started. Retry this connection when ready; use the advanced terminal command for foreground mode.")
        else:
            run(path)
        return
    a.config = resolve_config(a.config, a.connector_id, a.context)
    if a.action == "start-service":
        service.install(read_config(a.config)["id"], Path(__file__), a.config)
    elif a.action == "stop-service":
        service.stop(read_config(a.config)["id"])
    elif a.action == "managed-run":
        run(a.config, managed=True)
    elif a.action == "renew":
        renew_locked(a.config)
    elif a.action=="doctor":
        sys.exit(0 if doctor(a.config) else 1)
    elif a.action in ("enable-mesh", "disable-mesh", "enable-credentials"):
        lock = os.open(str(a.config)+".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if a.action=="enable-credentials": enable_credentials(a.config)
            else: configure_mesh(a.config, a.action == "enable-mesh")
        finally:
            os.close(lock)
    else:
        run(a.config, once=a.action == "once")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except SetupError as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)
    except RuntimeError as e:
        print("Local connector service operation failed; check user systemd and service ownership.", file=sys.stderr)
        sys.exit(1)
    except APIError as e:
        print("Connector stopped: API returned HTTP", e.status, file=sys.stderr)
        sys.exit(1)
    except Exception:
        print("Connector stopped. Review local configuration, namespace setup and credentials; no secrets logged.", file=sys.stderr)
        sys.exit(1)
