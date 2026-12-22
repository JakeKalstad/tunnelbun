"""Connector diagnostics and create-only Secret helpers. Never send raw errors or password values."""
import base64
import json
import secrets
import socket
import ssl
import urllib.error
import time

REPO = {"postgres":"postgres","redis":"redis","rabbitmq":"rabbitmq","mariadb":"mariadb"}
KEYS = {"postgres":["POSTGRES_PASSWORD"],"redis":["REDIS_PASSWORD"],"rabbitmq":["RABBITMQ_DEFAULT_USER","RABBITMQ_DEFAULT_PASS"],"mariadb":["MARIADB_ROOT_PASSWORD"]}


def official_image(preset, image):
    repo = image.split("@", 1)[0].rsplit(":", 1)[0] if "@" not in image else image.split("@", 1)[0]
    return preset in REPO and repo in {REPO[preset], "library/"+REPO[preset], "docker.io/library/"+REPO[preset]}


def secret_name(name):
    return "tb-" + name + "-credentials"


def credential_objects(namespace):
    return [
        {"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"connector-credentials","namespace":namespace},
         "rules":[{"apiGroups":[""],"resources":["secrets"],"verbs":["create"]}]},
        {"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"name":"connector-credentials","namespace":namespace},
         "subjects":[{"kind":"ServiceAccount","name":"connector","namespace":namespace+"-control"}],
         "roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"connector-credentials"}}
    ]


def generated_secret(namespace, spec, labels):
    if spec.get("credential_mode") != "auto" or spec.get("secret") != secret_name(spec["name"]) or not official_image(spec["preset"],spec["image"]):
        raise ValueError("Invalid generated credential request")
    values = {key: secrets.token_urlsafe(32) for key in KEYS[spec["preset"]]}
    if spec["preset"] == "rabbitmq":
        values["RABBITMQ_DEFAULT_USER"] = "tunnelbun"
    return {"apiVersion":"v1","kind":"Secret","metadata":{"name":spec["secret"],"namespace":namespace,"labels":labels},
            "type":"Opaque","stringData":values}


def expiry_hint(token):
    # JWT payload is not verified here; the Kubernetes API authenticates the token.
    try:
        payload=token.split(".")[1]
        if len(payload)>16384: return 0
        expiry=json.loads(base64.urlsafe_b64decode(payload+"="*(-len(payload)%4))).get("exp",0)
        return expiry if type(expiry) is int and 0 < expiry < 4102444800 else 0
    except (ValueError, UnicodeError, IndexError, AttributeError, TypeError):
        return 0


class DiagnosticError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(MESSAGES[code])


def error_code(exc):
    if isinstance(exc, DiagnosticError): return exc.code
    status=getattr(exc,"status",None)
    if status in (401,403,404,409,422,429):
        return {401:"auth",403:"rbac",404:"missing",409:"conflict",422:"invalid",429:"rate"}[status]
    if status: return "api"
    reason=exc.reason if isinstance(exc,urllib.error.URLError) else exc
    if isinstance(reason,ssl.SSLError): return "tls"
    if isinstance(reason,(TimeoutError,socket.timeout)): return "timeout"
    if isinstance(reason,(OSError,urllib.error.URLError)): return "unreachable"
    return "inventory"


MESSAGES={
    "auth":"Kubernetes rejected the connector credential. Stop the connector, run renew, then run it again.",
    "rbac":"Kubernetes denied a connector permission. Verify the selected namespace and RoleBinding locally.",
    "missing":"A required Kubernetes resource or API is missing. Verify the context and namespace.",
    "conflict":"A resource already exists or changed. Inspect it locally; nothing is overwritten.",
    "invalid":"Kubernetes rejected the resource definition. Inspect local admission policy and quota.",
    "rate":"Kubernetes is rate limiting requests. Wait and retry.",
    "api":"Kubernetes returned an API error. Check cluster readiness.",
    "tls":"TLS verification failed. Verify the cluster identity and CA; do not disable TLS verification.",
    "timeout":"Kubernetes API request timed out. Check the cluster and local endpoint.",
    "unreachable":"Kubernetes API is unreachable. Check that the cluster is running and the endpoint has not changed.",
    "inventory":"Managed inventory was invalid or could not be decoded. Inspect deployments and services locally.",
    "storage":"No default StorageClass is available. Run kubectl get storageclass and configure storage before deploying.",
    "setup":"Connector registration received; local namespace setup has not finished.",
}
def diagnostic(config, code=""):
    return {"cluster_uid":config.get("cluster_uid", ""),"context":config["admin_context"],"endpoint":config["api"],"code":code,
            "expiry":expiry_hint(config["api_token"]),"generate_credentials":config.get("generate_credentials",False)}
