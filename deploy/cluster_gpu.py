"""Read-only, bounded Kubernetes GPU inventory. No node identities leave the host."""
import re

NAMESPACE = re.compile(r"^tb-[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?$")


def node_summary(nodes):
    if not isinstance(nodes, list) or len(nodes) > 256:
        raise ValueError("GPU inventory exceeds supported bounds")
    total = ready = count = 0
    for node in nodes:
        status = node.get("status", {})
        raw = status.get("allocatable", {}).get("nvidia.com/gpu", "0")
        if not isinstance(raw, str) or not re.fullmatch(r"[0-9]{1,4}", raw):
            raise ValueError("Invalid NVIDIA GPU quantity")
        gpus = int(raw)
        total += gpus
        if not node.get("spec", {}).get("unschedulable") and any(
            c.get("type") == "Ready" and c.get("status") == "True"
            for c in status.get("conditions", [])
        ):
            ready += gpus
            count += bool(gpus)
    if total > 16384:
        raise ValueError("GPU inventory exceeds supported bounds")
    return {"state": "reported", "total": total, "ready": ready, "nodes": count}


def inventory(api):
    # No new cluster-wide privilege unless the operator explicitly grants it.
    # A failed/partial list is unknown, not an assertion of zero GPUs.
    try:
        result = api.request("GET", "/api/v1/nodes?limit=256")
        if result.get("metadata", {}).get("continue"):
            return {"state": "unavailable"}
        return node_summary(result["items"])
    except Exception as exc:
        if getattr(exc, "status", None) == 403:
            return {"state": "permission"}
        if getattr(exc, "status", None) is not None or isinstance(exc, (OSError, ValueError, TypeError, KeyError, AttributeError)):
            return {"state": "unavailable"}
        raise


def inventory_objects(namespace):
    if not NAMESPACE.fullmatch(namespace):
        raise ValueError("Expected a dedicated Tunnelbun application namespace")
    name = "tunnelbun-gpu-inventory-" + namespace
    # Names of application namespaces are bounded by the connector; use a hash
    # for a stable, valid DNS label even for unusually long existing names.
    if len(name) > 63:
        import hashlib
        name = "tunnelbun-gpu-inventory-" + hashlib.sha256(namespace.encode()).hexdigest()[:24]
    return [
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
         "metadata": {"name": name},
         "rules": [{"apiGroups": [""], "resources": ["nodes"], "verbs": ["list"]}]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
         "metadata": {"name": name},
         "subjects": [{"kind": "ServiceAccount", "name": "connector", "namespace": namespace + "-control"}],
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": name}},
    ]
