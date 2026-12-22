#!/usr/bin/env python3
"""Create or verify the dedicated standard-mode Pipkin claim; never adopt or delete."""
import json
import subprocess
import sys

NAME = "tunnelbun-workspace"
OWNER = "tunnelbun.io/workspace-namespace-uid"


def k(ctx, ns, *args, data=None):
    cmd = ["kubectl", "--context", ctx, "--request-timeout=20s"]
    if ns:
        cmd += ["-n", ns]
    return subprocess.run(cmd + list(args), input=data, text=True, check=True,
                          stdout=subprocess.PIPE, timeout=30).stdout


def valid_claim(claim, uid):
    meta, spec, status = claim["metadata"], claim["spec"], claim.get("status", {})
    return (meta.get("name") == NAME and bool(uid)
            and meta.get("annotations", {}).get(OWNER) == uid
            and meta.get("labels", {}).get("tunnelbun.io/pipkin-workspace") == "true"
            and not meta.get("deletionTimestamp")
            and spec.get("accessModes") == ["ReadWriteOnce"]
            and spec.get("volumeMode", "Filesystem") == "Filesystem"
            and spec.get("resources", {}).get("requests", {}).get("storage") in ("5Gi", "5120Mi")
            and not any(spec.get(key) for key in ("selector", "dataSource", "dataSourceRef"))
            and status.get("phase", "Pending") in ("Pending", "Bound"))


def ensure(ctx, ns):
    namespace = json.loads(k(ctx, "", "get", "namespace", ns, "-o", "json"))
    meta = namespace["metadata"]
    labels = meta.get("labels", {})
    if (labels.get("tunnelbun.io/ai-managed") != "true"
            or labels.get("tunnelbun.io/ai-retention") != "standard"
            or labels.get("pod-security.kubernetes.io/enforce") != "restricted"
            or meta.get("deletionTimestamp")
            or meta.get("annotations", {}).get("tunnelbun.io/ai-cancelled")
            or not meta.get("uid")):
        raise ValueError("Standard workspace identity could not be verified")
    uid = meta["uid"]
    current = k(ctx, ns, "get", "pvc", NAME, "--ignore-not-found", "-o", "json").strip()
    if current:
        if not valid_claim(json.loads(current), uid):
            raise ValueError("Existing workspace storage is unrelated or changed")
        return
    manifest = {"apiVersion": "v1", "kind": "PersistentVolumeClaim",
                "metadata": {"name": NAME, "labels": {"tunnelbun.io/pipkin-workspace": "true"},
                             "annotations": {OWNER: uid}},
                "spec": {"accessModes": ["ReadWriteOnce"], "volumeMode": "Filesystem",
                         "resources": {"requests": {"storage": "5Gi"}}}}
    claim = json.loads(k(ctx, ns, "create", "-f", "-", "-o", "json", data=json.dumps(manifest)))
    if not valid_claim(claim, uid):
        raise ValueError("New workspace storage could not be verified")


if __name__ == "__main__":
    try:
        if len(sys.argv) != 3:
            raise ValueError("Expected context and namespace")
        ensure(*sys.argv[1:])
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        print("Workspace storage could not be verified or created safely; existing resources kept.", file=sys.stderr)
        sys.exit(1)
