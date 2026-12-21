"""Local pairing credential custody and verified HTTPS requests (no redirects/proxies)."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import urllib.request
import urllib.error

ID = re.compile(r"[A-Za-z0-9_-]{43}\Z")
DEFAULT_CA = "/usr/local/share/tunnelbun/ca.crt"


def read_private(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    with os.fdopen(fd, "r") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 65536:
            raise ValueError("Unsafe local state")
        value = json.load(source)
        if not isinstance(value, dict):
            raise ValueError("Invalid local state")
        return value


def write_private(path, value):
    tmp = path.parent / ("state-" + secrets.token_hex(12))
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "w") as out:
            json.dump(value, out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
        fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        tmp.unlink(missing_ok=True)


def credential_path(directory, scope):
    return directory / ("pair-" + hashlib.sha256(json.dumps(scope).encode()).hexdigest() + ".json")


def credential(directory, scope):
    if not scope or not all(scope):
        return {}
    value = read_private(credential_path(directory, scope))
    if not value:
        return {}
    if value.get("scope") != list(scope) or not isinstance(value.get("token"), str) or not ID.fullmatch(value["token"]) or not isinstance(value.get("ca"),str) or not Path(value["ca"]).is_absolute():
        raise ValueError("Invalid local pairing credential")
    return value


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(scope, ca, endpoint, body, token=""):
    context = ssl.create_default_context(cafile=ca)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                         urllib.request.HTTPSHandler(context=context))
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(scope[1].rstrip("/") + "/api/v1/cluster-connectors/" + scope[0] + "/" + endpoint,
                                 data=json.dumps(body).encode(), headers=headers, method="POST")
    with opener.open(req, timeout=10) as response:
        data = response.read(1025)
        if len(data) > 1024:
            raise ValueError("Invalid pairing response")
        return json.loads(data)


def begin(directory, scope, ca):
    """Commit the candidate locally before requesting approval. A lost reply can be retried."""
    path = credential_path(directory, scope)
    value = credential(directory, scope)
    if not value:
        value = {"scope": list(scope), "token": secrets.token_urlsafe(32), "ca": ca}
        write_private(path, value)
    # The operator explicitly selected a verified CA. Keep the candidate token
    # across certificate file relocation, but commit the new path only after TLS succeeds.
    value["ca"] = ca
    try:
        response = request(scope, ca, "pair-status", {}, value["token"])
        if response.get("paired") is True:
            value["approved"] = True
            value.pop("challenge", None)
            write_private(path, value)
            return value
    except urllib.error.HTTPError as exc:
        if exc.code != 403:
            raise
    value["approved"] = False
    digest = hashlib.sha256(value["token"].encode()).hexdigest()
    response = request(scope, ca, "pair", {"hash": digest})
    challenge = response.get("challenge", "")
    if not ID.fullmatch(challenge):
        raise ValueError("Invalid pairing response")
    value["challenge"] = challenge
    write_private(path, value)
    return value


def code(value):
    return hashlib.sha256(value["token"].encode()).hexdigest()[:8]
