#!/usr/bin/env python3
"""Fake Kubernetes state for generated-launcher integration tests only."""
import json
import os
from pathlib import Path
import sys
import yaml

state_file = Path(os.environ["FAKE_AI_STATE"])
s = json.loads(state_file.read_text())
args = sys.argv[1:]
for flag in ("--context", "-n"):
    if flag in args:
        i = args.index(flag)
        del args[i:i+2]
args = [x for x in args if not x.startswith("--request-timeout=")]
fmt = args[args.index("-o")+1] if "-o" in args else ""
def save():
    state_file.write_text(json.dumps(s))
def output(obj):
    print(json.dumps(obj))
def done(obj):
    obj["metadata"]["uid"] = obj["metadata"]["name"] + "-uid"
    obj["status"] = {"conditions": [{"type": "SuccessCriteriaMet", "status": "True"},
                                    {"type": "Complete", "status": "True"}]}
    return obj
def create(obj):
    name = obj["metadata"]["name"]
    if obj["kind"] == "Job":
        assert name not in s["jobs"], "Duplicate Job creation"
        s["created"].append(name)
        if name == "tunnelbun-ai-gpu-check":
            # API canonical quantity, independent of submitted YAML quantity.
            obj["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]["memory"] = "8Gi"
        s["jobs"][name] = done(obj)
    if obj["kind"] == "PersistentVolumeClaim":
        obj["status"] = {"phase": "Bound"}
        claims = s.setdefault("claims", {})
        assert name not in claims, "Duplicate PVC creation"
        obj["metadata"]["uid"] = name + "-uid"
        claims[name] = obj
    save()
    return obj

if args[0] == "config":
    if fmt == "json":
        output({"clusters": [{"cluster": {"server": s["api"]}}]})
    else:
        print(s["api"])
elif args[0] == "create":
    if args[1] == "namespace":
        assert not s.get("namespace"), "Duplicate namespace creation"
        s["namespace"] = {"metadata": {"name": args[2], "uid": args[2] + "-uid", "labels": {}}}
        save()
    else:
        docs = list(yaml.safe_load_all(sys.stdin.read()))
        if "--dry-run=client" in args:
            if s.pop("interrupt_before_stage", False):
                save()
                sys.exit(1)
            output(docs[0])
        else:
            for obj in docs:
                created = create(obj)
                if fmt == "json":
                    output(created)
elif args[0] == "label":
    s["namespace"]["metadata"]["labels"].update(dict(x.split("=", 1) for x in args[3:]))
    save()
elif args[0] == "get":
    kind = args[1]
    if kind == "nodes":
        output({"items": [{"status": {"allocatable": {"nvidia.com/gpu": "1"},
                                          "conditions": [{"type": "Ready", "status": "True"}]}}]})
    elif kind == "storageclass":
        output({"items": [{"metadata": {"annotations": {"storageclass.kubernetes.io/is-default-class": "true"}}}]})
    elif kind == "namespace":
        if fmt == "json":
            output(s["namespace"])
        elif fmt.startswith("jsonpath"):
            print(s["namespace"]["metadata"].get("annotations", {}).get("tunnelbun.io/ai-cancelled", ""), end="")
    elif kind == "pvc":
        claims = s.get("claims", {})
        name = args[2] if len(args) > 2 and not args[2].startswith("-") else None
        if name is None:
            if fmt == "json":
                output({"items": list(claims.values())})
        elif name in claims:
            if fmt == "json":
                output(claims[name])
        elif "--ignore-not-found" not in args:
            sys.exit(1)
    elif kind == "deployment":
        pass
    elif kind.startswith("pods,"):
        output({"items": list(s["jobs"].values())})
    elif kind == "job":
        job = s["jobs"].get(args[2])
        if job:
            if fmt == "json":
                output(job)
            elif fmt.startswith("jsonpath"):
                print(job["metadata"]["uid"] + ("|" if "deletionTimestamp" in fmt else ""), end="")
        elif "--ignore-not-found" not in args:
            sys.exit(1)
    elif kind == "pods":
        assert "tunnelbun-zdr-session" in s["jobs"], "No session Job"
        assert "job-name=tunnelbun-zdr-session" in args
        assert fmt.startswith("jsonpath")
        print("session-pod", end="")
    elif kind == "pod":
        assert args[2] == "session-pod" and "tunnelbun-zdr-session" in s["jobs"]
        assert fmt == "json"
        s["pod_status_checked"] = True
        save()
        output({"metadata": {"name": "session-pod"}, "status": {
            "phase": "Running",
            "containerStatuses": [{"name": "model", "ready": True, "state": {"running": {}}},
                                  {"name": "pipkin", "ready": True, "state": {"running": {}}}],
            "conditions": [{"type": "Ready", "status": "True"}]}})
    else:
        raise AssertionError(args)
elif args[0] == "logs":
    # A GPU log API outage must not stall a completed GPU Job.
    sys.exit(1)
elif args[0] == "delete":
    if args[1] == "job":
        for name in args[2:]:
            if not name.startswith("-"):
                s["jobs"].pop(name, None)
        save()
elif args[0] == "apply":
    assert s["jobs"].get("tunnelbun-model-stage")
    docs = list(yaml.safe_load_all(sys.stdin.read()))
    # Preserve the manifests so the integration test can verify the exact
    # claim mounted by Pipkin, not merely that apply was invoked.
    s["applied"] = docs
    s["activated"] = True
    save()
elif args[0] in ("rollout", "wait"):
    pass
elif args[0] == "port-forward":
    assert "--address" in args and "127.0.0.1" in args
    if "pod/session-pod" in args:
        assert s.get("pod_status_checked"), "Port-forward before Pod readiness"
    else:
        assert "deployment/tunnelbun-pipkin" in args and s.get("activated")
    s["forwarded"] = True
    save()
else:
    raise AssertionError(args)
