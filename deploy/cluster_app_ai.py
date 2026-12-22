"""Scoped AI status and lifecycle: fixed resource names only, no logs or data."""
import re

NAME = re.compile(r"^[a-z][a-z0-9-]{0,30}[a-z0-9]$|^[a-z]$")
PIPKIN_DIGEST = re.compile(r"^ghcr\.io/jakekalstad/pipkin@sha256:[a-f0-9]{64}$")
TOKEN = re.compile(r"^[A-Za-z0-9_-]{43}$")
JOBS = ("tunnelbun-ai-gpu-check", "tunnelbun-model-stage", "tunnelbun-zdr-session", "tunnelbun-ai-gpu-recheck")
RECHECK = JOBS[3]
SESSION = JOBS[2]
DEPLOYS = ("tunnelbun-model", "tunnelbun-pipkin")


def names(value, config):
    if not isinstance(value, list) or len(value) > 8 or len(set(value)) != len(value):
        raise ValueError("Invalid AI watch list")
    for ns in value:
        if (not isinstance(ns, str) or not NAME.fullmatch(ns)
                or ns in ("default", config["namespace"], config["namespace"] + "-control")
                or ns.startswith("kube-")):
            raise ValueError("Invalid AI namespace")
    return value


def path(ns, kind, name):
    group = "batch" if kind == "jobs" else "apps"
    return "/apis/" + group + "/v1/namespaces/" + ns + "/" + kind + "/" + name


def get(api, endpoint):
    try:
        return api.request("GET", endpoint)
    except Exception as e:
        if getattr(e, "status", None) == 404:
            return None
        raise


def complete(job):
    return any(x.get("type") == "Complete" and x.get("status") == "True"
               for x in job.get("status", {}).get("conditions", []))


def failed(job):
    return bool(job.get("metadata", {}).get("deletionTimestamp")) or any(x.get("type") in ("Failed", "FailureTarget") and x.get("status") == "True"
               for x in job.get("status", {}).get("conditions", []))


def pipkin_image(obj):
    # Only publish the official image digest, never custom repository names,
    # command arguments, environment, or workload data.
    for container in obj.get("spec", {}).get("template", {}).get("spec", {}).get("containers", []):
        image = container.get("image", "")
        if container.get("name") == "pipkin" and isinstance(image, str) and PIPKIN_DIGEST.fullmatch(image):
            return image
    return ""


def status(api, ns):
    # Fixed phase/mode, namespace, and optional official image digest only.
    result = {"namespace": ns, "phase": "unavailable", "mode": ""}
    try:
        completed_phase = None
        for name, phase in ((SESSION, "starting"), (JOBS[1], "download"), (RECHECK, "gpu"), (JOBS[0], "gpu")):
            try:
                job = get(api, path(ns, "jobs", name))
            except Exception as e:
                if name == RECHECK and getattr(e, "status", None) == 403:
                    # Older workspace roles predate this optional Job.
                    continue
                raise
            if job is not None:
                if name != SESSION and complete(job) and not failed(job):
                    if completed_phase is None:
                        completed_phase = "gpu_complete" if name in (JOBS[0], RECHECK) else "download_complete"
                    continue
                result["phase"] = "failed" if failed(job) else phase
                if name == SESSION:
                    result["mode"] = "zdr"
                    image = pipkin_image(job)
                    if image:
                        result["pipkin_image"] = image
                    if result["phase"] != "failed" and not complete(job) and job.get("status", {}).get("ready", 0) >= 1:
                        result["phase"] = "ready"
                return result
        deployments = [get(api, path(ns, "deployments", name)) for name in DEPLOYS]
        result["phase"] = completed_phase or "empty"
        if any(d is not None for d in deployments):
            result["mode"] = "standard"
            if deployments[1] is not None:
                image = pipkin_image(deployments[1])
                if image:
                    result["pipkin_image"] = image
            result["phase"] = "starting"
            if any(d is not None and d.get("status", {}).get("observedGeneration") == d.get("metadata", {}).get("generation") and any(c.get("type") == "Progressing" and c.get("status") == "False" and c.get("reason") == "ProgressDeadlineExceeded" for c in d.get("status", {}).get("conditions", [])) for d in deployments):
                result["phase"] = "failed"
            elif all(d is not None and d.get("spec", {}).get("replicas") == 0 for d in deployments):
                result["phase"] = "paused"
            elif all(d is not None and d.get("spec", {}).get("replicas") == 1
                     and d.get("status", {}).get("readyReplicas") == 1
                     and d.get("status", {}).get("observedGeneration") == d.get("metadata", {}).get("generation")
                     for d in deployments):
                result["phase"] = "ready"
        return result
    except (OSError, ValueError, KeyError, TypeError):
        return result
    except Exception as e:
        # Kubernetes API failures are intentionally collapsed; no raw error or content.
        if getattr(e, "status", None) is not None:
            result["phase"] = "permission_denied" if e.status == 403 else "unavailable"
            return result
        raise


def execute(api, job, watched):
    if not isinstance(job, dict) or set(job) != {"id", "namespace", "action"} or not TOKEN.fullmatch(job["id"]):
        raise ValueError("Invalid AI lifecycle operation")
    ns, action = job["namespace"], job["action"]
    if ns not in watched or action not in ("stop", "resume"):
        raise ValueError("AI operation outside explicit watch scope")
    if action == "stop":
        for name in JOBS:
            endpoint = path(ns, "jobs", name)
            obj = get(api, endpoint)
            if obj is not None:
                meta = obj["metadata"]
                api.request("DELETE", endpoint, {"apiVersion": "v1", "kind": "DeleteOptions",
                            "propagationPolicy": "Foreground", "preconditions": {
                                "uid": meta["uid"], "resourceVersion": meta["resourceVersion"]}})
    # ZDR namespaces never receive the scale privilege. Only existing deployments
    # are scaled, with resourceVersion preconditions, never created or replaced.
    if action == "resume":
        current = status(api, ns)
        if current.get("phase") != "paused" or current.get("mode") != "standard":
            raise ValueError("Only stopped standard workloads can resume")
    for name in DEPLOYS:
        endpoint = path(ns, "deployments", name)
        obj = get(api, endpoint)
        if obj is None:
            if action == "resume":
                raise ValueError("Deployment missing")
            continue
        scale = get(api, endpoint + "/scale")
        if scale is None or scale["metadata"]["uid"] != obj["metadata"]["uid"]:
            raise ValueError("Deployment identity changed")
        api.request("PATCH", endpoint + "/scale",
                    {"metadata": {"resourceVersion": scale["metadata"]["resourceVersion"]},
                     "spec": {"replicas": 1 if action == "resume" else 0}},
                    "application/merge-patch+json")
