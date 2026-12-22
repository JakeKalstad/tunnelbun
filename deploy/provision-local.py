#!/usr/bin/env python3
"""Authenticated loopback provisioning UI; fixed local operations only."""
import argparse
import getpass
import hashlib
import warnings
import importlib.util
import signal
import ssl
import urllib.error
from http.cookies import SimpleCookie, CookieError
import re
from urllib.parse import urlsplit
import html
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode

ROOT = Path(__file__).resolve().parent
worker_spec = importlib.util.spec_from_file_location("provision_worker", ROOT/"provision-worker.py")
worker = importlib.util.module_from_spec(worker_spec)
worker_spec.loader.exec_module(worker)
pairing_api = worker.load("provision_pair")
local_cluster_state = worker.load("local_cluster_state")
BOOTSTRAP_TTL = 10 * 60
SESSION_TTL = 4 * 60 * 60

LOCAL_STYLE = """
:root {
    color-scheme: light;
    font: 16px/1.55 Inter, system-ui, sans-serif;
    --canvas: #f7eedf;
    --surface: #fffdf8;
    --surface-alt: #e8ecdd;
    --text: #293b32;
    --heading: #704c38;
    --brand: #365b43;
    --on-brand: #fffdf8;
    --border: #d8cbb9;
    --control: #8b7d69;
}
@media (prefers-color-scheme: dark) {
    :root {
        color-scheme: dark;
        --canvas: #17271f;
        --surface: #23382c;
        --surface-alt: #2d4435;
        --text: #f7eedf;
        --heading: #f4d9bc;
        --brand: #bbd5b2;
        --on-brand: #17271f;
        --border: #45614e;
        --control: #8fa48e;
    }
}
* { box-sizing: border-box; }
body { max-width: 48rem; margin: auto; padding: clamp(1rem, 4vw, 2rem); background: var(--canvas); color: var(--text); }
section, details, .next { background: var(--surface); border: 1px solid var(--border); border-radius: .75rem; padding: 1.25rem; margin: 1rem 0; }
.next { background: var(--surface-alt); }
h1, h2 { color: var(--heading); line-height: 1.2; }
h1 { font-size: clamp(1.6rem, 5vw, 2rem); }
h2 { font-size: 1.25rem; margin-top: 0; }
a { color: var(--brand); }
button, input, select { font: inherit; padding: .65rem; border-radius: .5rem; max-width: 100%; }
input:not([type=checkbox]), select {
    display: block; width: 100%; min-height: 44px; margin-top: .35rem;
    background: var(--surface); color: var(--text); border: 1px solid var(--control);
}
button { min-height: 44px; border: 1px solid var(--brand); color: var(--on-brand); background: var(--brand); font-weight: 650; cursor: pointer; }
button:disabled { cursor: default; opacity: .55; }
:focus-visible { outline: 3px solid var(--brand); outline-offset: 3px; }
summary { cursor: pointer; font-weight: 650; }
dd { overflow-wrap: anywhere; margin-left: 0; }
"""
STATUS_LABELS = {'idle':'Ready to begin','pending':'Approved; queued locally','running':'Working — refresh to check progress','succeeded':'Completed','failed':'Could not complete','declined':'Not approved','interrupted':'Interrupted — check actual state before retrying','cancelled':'Cancelled locally — partial resources are preserved'}

ACTIONS = {
    'recover': 'Recover existing workspace connection',
    'prepare': 'Check NVIDIA container access',
    'create': 'Create dedicated GPU workspace',
    'connect': 'Connect GPU workspace',
    'connect-cluster': 'Connect or resume existing cluster',
    'verify': 'Verify existing GPU workspace',
    'check': 'Check connector',
    'repair': 'Renew and reconnect',
    'stop': 'Stop local connector service',
    'reporting': 'Enable read-only GPU reporting',
    'credentials': 'Enable generated application credentials',
}

# Only operational checkpoints are retained, regardless of application retention mode.
FINAL_STATES = frozenset(('succeeded', 'failed', 'declined', 'interrupted', 'cancelled'))
JOB_STATES = FINAL_STATES | {'pending', 'running'}


def checkpoint(value, restoring=False):
    clean = {'action': '', 'status': 'idle', 'stages': {}}
    if not isinstance(value, dict):
        return clean
    stages = value.get('stages')
    if isinstance(stages, dict):
        clean['stages'] = {k: v for k, v in stages.items()
                           if k in ACTIONS and isinstance(v, str) and v in FINAL_STATES}
    action, status = value.get('action'), value.get('status')
    if isinstance(action, str) and action in ACTIONS:
        clean['action'] = action
        clean['status'] = status if isinstance(status, str) and status in JOB_STATES else 'interrupted'
        if restoring and clean['status'] in ('pending', 'running'):
            clean['status'] = 'interrupted'
        if clean['status'] in FINAL_STATES:
            clean['stages'][action] = clean['status']
    return clean


def inventory():
    """Read-only, bounded discovery; never return raw kubeconfig or stderr."""
    def query(args):
        try:
            result = subprocess.run(args, capture_output=True, text=True, timeout=4, check=False)
            return result.stdout if result.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired):
            return None
    gpu = query(['nvidia-smi', '--query-gpu=name,memory.total', '--format=csv,noheader,nounits'])
    contexts = query(['kubectl', 'config', 'get-contexts', '-o', 'name'])
    profiles = query(['minikube', 'profile', 'list', '-o', 'json'])
    current = query(['kubectl', 'config', 'current-context'])
    try:
        data = json.loads(profiles or '{}')
        entries = [x for key in ('valid', 'invalid', 'Valid', 'Invalid') for x in (data.get(key) or [])]
        names = sorted({str(x.get('Name', x.get('name'))) for x in entries if isinstance(x, dict) and (x.get('Name') or x.get('name'))})
    except (ValueError, TypeError, AttributeError):
        names = []
    absent = False
    try:
        # Pin Docker to the same local daemon used by uninstall.
        env = dict(os.environ, DOCKER_HOST='unix:///var/run/docker.sock', DOCKER_CONTEXT='')
        absent = 'tunnelbun-gpu' not in names and local_cluster_state.absent('tunnelbun-gpu', Path.home(), lambda *args: subprocess.run(args, env=env, capture_output=True, text=True, timeout=4), os.environ.get('MINIKUBE_HOME'))
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        pass
    return {'local_gpu_absent': absent, 'gpu': gpu.splitlines()[:16] if gpu is not None else None,
            'contexts': contexts.splitlines()[:64] if contexts is not None else None,
            'profiles': names[:64] if profiles is not None else None,
            'current': current.strip() if current and current.strip() in (contexts or '').splitlines() else None}


def recommended_step(job, existing, config_ready, recoverable=False):
    """Recommend a safe next action without treating past success as live health."""
    if job['status'] in ('pending', 'running'):
        return None, 'An operation is underway. Refresh this page to check progress.'
    if existing and not config_ready:
        return ('recover', 'Recover the connection to your existing workspace.') if recoverable else (None, 'An existing AI workspace needs repair. Do not create another workspace.')
    stages = job.get('stages', {})
    if not existing:
        return 'create', 'Create your private AI workspace once graphics support is ready.'
    if stages.get('connect') != 'succeeded':
        return 'connect', 'Connect your AI workspace to Tunnelbun. The connector checks GPU readiness first.'
    return None, 'Return to Tunnelbun and check that your AI workspace is connected.'


def workspace_state(discovered, config):
    """Recognise existing workspaces even when their configuration is incomplete."""
    if discovered.get('local_gpu_absent'):
        try:
            local_cluster_state.private_artifacts(config, os.getuid())
            return False, False
        except (RuntimeError, OSError):
            pass
    exists = config.exists() or config.is_symlink()
    profiles = discovered.get('profiles')
    contexts = discovered.get('contexts')
    existing = exists or 'tunnelbun-gpu' in (profiles or []) or 'tunnelbun-gpu' in (contexts or [])
    return existing, config.is_file() and not config.is_symlink()


def action_allowed(action, existing, ready, recoverable=False):
    if action in ("connect-cluster", "check", "repair", "stop", "reporting", "credentials"):
        return True
    if action == 'recover':
        return existing and (ready or recoverable)
    if action == 'create':
        return not existing
    if action in ('verify', 'connect'):
        return existing and ready
    return action == 'prepare'


def can_recover(discovered, config):
    return not discovered.get('local_gpu_absent') and not config.exists() and not config.is_symlink() and 'tunnelbun-gpu' in (discovered.get('contexts') or [])


def pairing_details(cid, origin):
    """Validate non-secret registration coordinates; never authorize an operation."""
    parsed = urlsplit(origin)
    if (not re.fullmatch(r'[A-Za-z0-9_-]{43}', cid)
            or not re.fullmatch(r'https://[^\s\x00-\x1f]+', origin)
            or not parsed.hostname or parsed.username or parsed.password
            or parsed.path not in ('', '/') or parsed.query or parsed.fragment):
        raise ValueError('Invalid pairing details')
    _ = parsed.port
    return cid, origin.rstrip("/")


def saved_registration(cid, origin):
    """Read-only hint for the UI; the worker independently validates saved credentials."""
    if not cid or not origin or not worker.ID.fullmatch(cid):
        return False
    import stat
    base = Path.home()/'.config/tunnelbun'
    for path in (base/('cluster-'+cid+'.json'), base/'cluster-apps.json'):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'r') as source:
                info = os.fstat(source.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 1024*1024:
                    continue
                config = json.load(source)
                if isinstance(config, dict) and config.get('id') == cid and config.get('controller','').rstrip('/') == origin.rstrip('/'):
                    return True
        except (OSError, ValueError, TypeError, AttributeError):
            pass
    return False


def interrupted_selection(scope):
    if not scope or not all(scope):
        return {}
    try:
        value = pairing_api.read_private(Path.home()/".config/tunnelbun"/("setup-cluster-"+scope[0]+".json"))
        if (value.get("id") == scope[0] and value.get("controller") == scope[1]
                and worker.clean(value.get("context"),200) and type(value.get("gpu")) is bool):
            return value
    except (OSError,ValueError,TypeError):
        pass
    return {}


def selected_context(value, discovered):
    if not value:
        return ""
    if (len(value) > 200 or value == "__tb_resume__" or value.startswith("-")
            or any(ord(c) < 32 or 127 <= ord(c) < 160 for c in value)
            or value not in (discovered.get('contexts') or [])):
        raise ValueError("Choose an available Kubernetes context")
    return value


def visible_job(job, scope, pairing):
    """A previous registration's completion is not this registration's status."""
    result = dict(job, stages=dict(job['stages']))
    if scope is None or scope != pairing:
        for action in worker.CONNECT_ACTIONS:
            result['stages'].pop(action, None)
        if result['action'] in worker.CONNECT_ACTIONS and result['status'] not in ('pending', 'running'):
            result.update(action='', status='idle')
    return result


def mode_link(mode, cid, origin, label):
    params = {'mode': mode}
    if cid and origin:
        params.update(connector=cid, controller=origin)
    return '<p><a href="/?'+html.escape(urlencode(params), quote=True)+'">'+html.escape(label)+'</a></p>'


def selected_context_safe(value, discovered):
    try:
        return bool(selected_context(value, discovered))
    except ValueError:
        return False


def page(title, body, refresh=False):
    return ('<!doctype html><html lang="en"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            + ('<meta http-equiv="refresh" content="4">' if refresh else '')+
            '<title>'+html.escape(title)+'</title><link rel="stylesheet" href="/style.css">'+body+'</html>')


def private_provisioning_directory():
    # mkdir(parents=True, mode=0700) does not apply the mode to intermediate
    # directories. Older assistants could leave the connector receipt parent
    # group-writable and consequently reject every new connection.
    parent = Path.home()/'.config/tunnelbun'
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid():
            raise RuntimeError('Tunnelbun configuration directory must be owned by the local user')
        if info.st_mode & 0o077:
            os.fchmod(fd, 0o700)
            print('Made the local Tunnelbun configuration directory private (0700).', flush=True)
    finally:
        os.close(fd)
    return parent/'provisioning'


def gpu_terminal_preflight():
    # This runs only in main, from the terminal before HTTP starts. No
    # browser request can execute sudo or provide a compatibility result.
    sys.path.insert(0, str(ROOT))
    gpu = worker.load("gpu-setup")
    try:
        check = gpu.terminal_bpf_preflight()
    except (gpu.SetupError, OSError, ValueError):
        print('Kernel BPF compatibility could not be checked. Existing cluster setup is still available.', flush=True)
        return None
    if check["hardened"]:
        print('Kernel BPF hardening is enabled. Use an existing GPU-capable cluster; no settings were changed.', flush=True)
    else:
        print('Kernel BPF compatibility verified (read-only).', flush=True)
    return check


class Provisioner:
    def __init__(self, directory, default_mode='cluster', pairing=None, registration_token=''):
        self.directory = directory
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if directory.is_symlink() or directory.stat().st_uid != os.getuid() or directory.stat().st_mode & 0o077:
            raise RuntimeError('Provisioning directory must be private and owned by the local user')
        self.path = directory/'job.json'
        self.draft_path = directory/'selection.json'
        self.draft = {}
        self.lock = threading.RLock()
        self.wake = threading.Event()
        self.token = secrets.token_urlsafe(32)  # CSRF, never sufficient for authentication.
        self.bootstrap = secrets.token_urlsafe(32)
        self.bootstrap_deadline = time.monotonic()+BOOTSTRAP_TTL
        self.session = None
        self.session_deadline = 0
        self.default_mode = default_mode
        self.default_pairing = pairing_details(*pairing) if pairing else None
        if registration_token and (not self.default_pairing or not worker.ID.fullmatch(registration_token)):
            raise ValueError('Invalid registration credential')
        self.registration_token = registration_token
        self.inventory_lock = threading.Lock()
        self.inventory_cache = None
        self.inventory_time = 0
        self.payload = None
        self.bpf_preflight = None
        self.process_handle = None
        self.cancel_requested = False
        self.connection_scope = None
        self.result = None
        try:
            draft = pairing_api.read_private(self.draft_path)
            scope = pairing_details(*draft.get("scope", [])) if draft.get("scope") else None
            mode = draft.get("mode")
            context = draft.get("context", "")
            if scope and mode in ("cluster", "ai-cluster", "gpu") and worker.clean(context, 200) and not context.startswith("-"):
                self.draft = {"scope": list(scope), "mode": mode, "context": context, "gpu": draft.get("gpu") is True, "ca": draft.get("ca", pairing_api.DEFAULT_CA)}
                self.connection_scope = scope
                if not self.default_pairing:
                    self.default_pairing, self.default_mode = scope, mode
        except (OSError, ValueError, TypeError):
            pass
        self.job = {'action':'', 'status':'idle', 'stages':{}}
        if self.path.is_symlink():
            raise RuntimeError('Provisioning checkpoint must not be a symbolic link')
        if self.path.exists():
            try:
                import stat
                fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, 'r') as source:
                    info = os.fstat(source.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                        raise RuntimeError('Provisioning checkpoint must be a private regular file')
                    raw = json.loads(source.read(65536))
                    self.job = checkpoint(raw, restoring=True)
                    if not self.connection_scope or raw.get("scope_key") != self.scope_key(self.connection_scope):
                        self.connection_scope = None
            except (ValueError, UnicodeError):
                self.job = checkpoint(None)
            self.save()

    def claim(self, key):
        with self.lock:
            if not re.fullmatch(r'[A-Za-z0-9_-]{43}',key) or not self.bootstrap or time.monotonic() >= self.bootstrap_deadline or not secrets.compare_digest(key, self.bootstrap):
                return None
            self.bootstrap = None
            self.session = secrets.token_urlsafe(32)
            self.session_deadline = time.monotonic()+SESSION_TTL
            return self.session

    def authorized(self, cookie):
        try:
            jar = SimpleCookie()
            jar.load(cookie or '')
            value = jar['tb_local'].value
        except (KeyError, CookieError):
            return False
        with self.lock:
            return bool(re.fullmatch(r'[A-Za-z0-9_-]{43}',value) and self.session and time.monotonic() < self.session_deadline and secrets.compare_digest(value, self.session))

    def revoke(self):
        with self.lock:
            self.session = None
            self.session_deadline = 0
            self.bootstrap = None
            self.registration_token = ""

    def staged_token(self, pairing):
        with self.lock:
            return self.registration_token if pairing and pairing == self.default_pairing else ""

    def remember(self, scope, mode, context="", gpu=False, ca=""):
        if not scope:
            return
        self.draft = {"scope": list(scope), "mode": mode, "context": context,
                      "gpu": bool(gpu), "ca": ca or pairing_api.DEFAULT_CA}
        pairing_api.write_private(self.draft_path, self.draft)

    def pairing_credential(self, scope):
        try:
            return pairing_api.credential(self.directory, scope)
        except (OSError, ValueError, TypeError):
            return {}

    def discover(self):
        with self.inventory_lock:
            if self.inventory_cache is None or time.monotonic() - self.inventory_time > 15:
                self.inventory_cache = inventory()
                self.inventory_time = time.monotonic()
            return self.inventory_cache

    @staticmethod
    def scope_key(scope):
        return hashlib.sha256(json.dumps(scope).encode()).hexdigest() if scope else ""

    def save(self):
        tmp = self.directory/('job-'+secrets.token_hex(8))
        fd = os.open(tmp, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd,'w') as out:
                json.dump(dict(checkpoint(self.job),scope_key=self.scope_key(self.connection_scope)),out)
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp,self.path)
            fd = os.open(self.directory, os.O_DIRECTORY | os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            tmp.unlink(missing_ok=True)

    def request(self, action, pairing=None, context_hint="", gpu_inventory=False, token="", ca="", *, session_cookie=None, mode=None):
        cid, controller = pairing or ('','')
        if action in ('connect','connect-cluster') and not token:
            token = self.staged_token(pairing)
            if not token:
                candidate = self.pairing_credential(pairing)
                if candidate.get("approved"):
                    token, ca = candidate["token"], candidate["ca"]
        payload = {'action':action, 'connector':cid, 'controller':controller, 'context':context_hint,
                   'gpu':gpu_inventory, 'token':token, 'ca':ca}
        # Only locally collected terminal metadata, never form data.
        if action == 'create' and self.bpf_preflight is not None:
            payload['bpf_preflight'] = dict(self.bpf_preflight)
        try:
            worker.validate(payload)
        except (ValueError, TypeError):
            return False
        with self.lock:
            if session_cookie is not None and not self.authorized(session_cookie):
                return False
            if action not in ACTIONS or self.job['status'] in ('pending','running'):
                return False
            stages = dict(self.job['stages'])
            if action in worker.CONNECT_ACTIONS:
                if self.connection_scope != pairing:
                    for key in worker.CONNECT_ACTIONS:
                        stages.pop(key, None)
                self.connection_scope = pairing
            if pairing and mode:
                self.remember(pairing, mode, context_hint, gpu_inventory, ca)
            self.payload = payload
            self.cancel_requested = False
            self.result = None
            self.job = {'action':action, 'status':'pending', 'stages':stages}
            try:
                self.save()
            except BaseException:
                self.payload = None
                self.job = {'action':action, 'status':'interrupted', 'stages':stages}
                raise
            self.wake.set()
            return True

    def cancel(self, cookie, scope=None):
        with self.lock:
            if not self.authorized(cookie) or self.job['status'] not in ('pending','running') or (self.job['action'] in worker.CONNECT_ACTIONS and scope != self.connection_scope):
                return False
            self.cancel_requested = True
            process = self.process_handle
            if process is None:
                return True
            try:
                os.killpg(process.pid,signal.SIGTERM)
            except ProcessLookupError:
                return True
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid,signal.SIGKILL)
            except ProcessLookupError:
                pass
        return True

    def process(self):
        self.wake.wait()
        self.wake.clear()
        with self.lock:
            payload = self.payload
            self.payload = None
            action = self.job['action']
            self.job['status'] = 'running'
            self.save()
        result = 1
        interrupted = False
        try:
            # The only child is a fixed typed worker. Secrets are never in argv,
            # env, URLs, stdout, stderr, or the local checkpoint.
            if not payload or self.cancel_requested:
                raise ValueError()
            if payload['context'] and payload['context'] not in (inventory()['contexts'] or []):
                result = 2
            else:
                with self.lock:
                    if self.cancel_requested:
                        raise ValueError()
                    process = subprocess.Popen(
                        ['/usr/bin/python3', '-I', str(ROOT/'provision-worker.py')],
                        cwd=ROOT.parent, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL, start_new_session=True)
                    self.process_handle = process
                try:
                    process.communicate(json.dumps(payload).encode(), timeout=1800)
                    result = process.returncode if process.returncode in worker.RESULTS else 1
                except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
                    interrupted = isinstance(exc, KeyboardInterrupt)
                    try:
                        os.killpg(process.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        process.wait()
                    result = 14
                    if interrupted:
                        raise
        except (OSError,ValueError):
            result = 1
        finally:
            completed_scope = (payload["connector"], payload["controller"]) if payload else None
            payload = None
            with self.inventory_lock:
                self.inventory_cache = None
            with self.lock:
                if result == 0 and action in ('connect','connect-cluster') and completed_scope == self.default_pairing:
                    self.registration_token = ''
                if result == 0 and action in ('connect','connect-cluster') and saved_registration(*completed_scope):
                    pairing_api.credential_path(self.directory, completed_scope).unlink(missing_ok=True)
                self.result = None if self.cancel_requested else result
                self.process_handle = None
                status = 'cancelled' if self.cancel_requested else 'interrupted' if interrupted or result == 14 else 'succeeded' if result == 0 else 'failed'
                self.job['status'] = status
                self.job['stages'][action] = status
                self.save()

    def handler(self, host):
        app = self
        class Handler(BaseHTTPRequestHandler):
            timeout = 10
            def log_message(self, *args):
                pass
            def valid(self):
                return self.headers.get('Host') == host
            def headers_common(self, referrer_policy="no-referrer"):
                self.send_header('Cache-Control','no-store')
                self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
                self.send_header('Referrer-Policy',referrer_policy)
                self.send_header('X-Content-Type-Options','nosniff')
            def reply(self, code, body, content_type='text/html; charset=utf-8', *, referrer_policy='no-referrer'):
                self.send_response(code)
                self.headers_common(referrer_policy)
                self.send_header('Content-Type',content_type)
                self.end_headers()
                self.wfile.write(body.encode())
            def redirect(self, location, cookie=None):
                self.send_response(303)
                self.headers_common()
                if cookie is not None:
                    self.send_header('Set-Cookie',cookie)
                self.send_header('Location',location)
                self.end_headers()
            def is_authorized(self):
                return app.authorized(self.headers.get('Cookie'))
            def locked(self):
                return self.reply(403,page("Local setup locked",'<h1>Authorise this browser</h1><p>Open the one-time authorisation link printed by the local assistant when it was started. If it has expired, close the assistant and start it again on this computer. The controller cannot authorise this session on your behalf.</p><p>Already authorised? <a href="/">Return to local setup</a> or reopen the guided link from Tunnelbun.</p>'))
            def wrong_address(self):
                return self.reply(403,page("Incorrect local address",'<h1>Open the local assistant</h1><p>Use the exact loopback address and authorisation link printed by the assistant. Other hostnames and network addresses are not accepted.</p>'))
            def rejected_form(self, message):
                return self.reply(403,page("Setup request not accepted",'<h1>Setup request not accepted</h1><p>'+html.escape(message)+'</p><p>No changes were made. Return to the guided setup link in Tunnelbun or <a href="/">open local setup</a> and submit a fresh form.</p>'))
            def do_GET(self):
                if not self.valid():
                    return self.wrong_address()
                try:
                    target = urlsplit(self.path)
                    if len(self.path)>2048:
                        raise ValueError()
                    if target.path == '/style.css' and not target.query:
                        return self.reply(200, LOCAL_STYLE, 'text/css; charset=utf-8')
                    if target.path == '/authorize':
                        q = parse_qs(target.query, max_num_fields=1, strict_parsing=True)
                        if set(q) != {'key'} or len(q['key'])!=1 or not re.fullmatch(r'[A-Za-z0-9_-]{43}',q['key'][0]):
                            raise ValueError()
                        session = app.claim(q['key'][0])
                        if not session:
                            return self.locked()
                        q = {'mode':app.default_mode}
                        if app.default_pairing:
                            q.update(connector=app.default_pairing[0], controller=app.default_pairing[1])
                        return self.redirect('/?'+urlencode(q), 'tb_local='+session+'; Path=/; HttpOnly; SameSite=Lax; Max-Age='+str(SESSION_TTL))
                    if not self.is_authorized():
                        return self.locked()
                    if target.path != '/':
                        raise ValueError()
                    prefill = parse_qs(target.query, max_num_fields=3, strict_parsing=True)
                    modes = prefill.pop('mode', [app.default_mode])
                    if len(modes)!=1 or modes[0] not in ('gpu','cluster','ai-cluster'):
                        raise ValueError()
                    mode = modes[0]
                    if prefill:
                        if set(prefill)!={'connector','controller'} or any(len(v)!=1 for v in prefill.values()):
                            raise ValueError()
                        cid, controller = pairing_details(prefill['connector'][0],prefill['controller'][0])
                    else:
                        cid, controller = app.default_pairing or ('', '')
                except ValueError:
                    return self.reply(400,'Invalid setup link. <a href="/">Open local setup</a>')
                if not cid or not controller:
                    # Bare launch intentionally has no connection form. It cannot
                    # guess a pending controller registration or its credential.
                    body = ('<h1>Choose your Tunnelbun registration</h1><p>This assistant is authorised, but no registration was selected. Return to the original Tunnelbun registration tab and open its registration-specific local setup link. The ID and controller address will be filled in automatically.</p>'
                            '<p>For the simplest flow, close this assistant and run the exact launch command from that registration tab instead.</p>'
                            '<details><summary>Enter registration details manually</summary><form method="get" action="/"><input type="hidden" name="mode" value="'+mode+'"><p><label>Connection ID<input name="connector" maxlength="43" required></label></p><p><label>Controller HTTPS address<input name="controller" maxlength="512" required></label></p><button>Open registration</button></form></details>'
                            '<form method="post" action="/"><input type="hidden" name="csrf" value="'+app.token+'"><button name="action" value="lock">Lock local assistant</button></form>')
                    return self.reply(200,page("Choose a registration",body),referrer_policy='same-origin')
                with app.lock:
                    scope = (cid,controller)
                    job = visible_job(app.job,app.connection_scope,scope)
                    result = app.result if app.job['action']==job['action'] and app.job['status']==job['status'] else None
                discovered = app.discover()
                candidate = app.pairing_credential(scope)
                draft = app.draft if app.draft.get("scope") == list(scope) and app.draft.get("mode") == mode else {}
                partial = interrupted_selection(scope) if not saved_registration(*scope) else {}
                if partial:
                    draft = dict(draft,context=partial['context'],gpu=partial['gpu'])
                busy = job['status'] in ('pending','running')
                esc = lambda x: html.escape(x,quote=True)
                def form_open():
                    return '<form method="post" action="/"><input type="hidden" name="csrf" value="'+app.token+'"><input type="hidden" name="mode" value="'+mode+'">'
                def coordinates():
                    if cid and controller:
                        return ('<details><summary>Connection details</summary><p>Connection <strong>'+esc(cid)+'</strong><br>Controller <strong>'+esc(controller)+'</strong></p></details>'+hidden_coordinates())
                    return ('<p><label>Connection ID <input name="connector" value="'+esc(cid)+'" maxlength="43" required></label></p>'
                            '<p><label>Controller HTTPS address <input name="controller" value="'+esc(controller)+'" maxlength="512" required></label></p>')
                def hidden_coordinates():
                    return '<input type="hidden" name="connector" value="'+esc(cid)+'"><input type="hidden" name="controller" value="'+esc(controller)+'">'
                def credentials():
                    if app.staged_token(scope):
                        token_field = '<p>Registration token supplied privately in the terminal. No need to enter it again.</p>'
                    elif candidate.get("approved"):
                        token_field = '<p>Secure pairing approved. The credential is stored privately on this computer.</p>'
                    elif saved:
                        token_field = '<p>Existing connector configuration found. Its saved credentials are used.</p>'
                    else:
                        token_field = '<details><summary>Advanced: original registration token</summary><p><label>Registration token<input type="password" name="token" maxlength="43" autocomplete="off" spellcheck="false"></label><small>Use the token from the original registration tab. If lost, revoke the unused registration and register again without recreating the workspace.</small></p></details>'
                    if saved or candidate.get("approved"):
                        return token_field
                    return (token_field+
                            '<p><label>Verified public controller CA file <input name="ca" maxlength="4096" value="'+esc(draft.get('ca',pairing_api.DEFAULT_CA))+'"></label><small>Use the trusted CA file on this computer. For a remote controller, download and verify its public CA before proceeding. Existing connections use their saved CA.</small></p>')
                def button(action, label=None, disabled=False):
                    return '<button name="action" value="'+action+'"'+(' disabled' if busy or disabled else '')+'>'+esc(label or ACTIONS[action])+'</button>'
                def display(values):
                    return esc(', '.join(values) if values else ('None reported' if values==[] else 'Unavailable'))
                status = '<p role="status"><strong>'+esc(STATUS_LABELS[job['status']])+'</strong>'
                if result is not None:
                    status += ' — '+esc(worker.RESULTS.get(result,worker.RESULTS[1]))
                status += '</p><p><a href="'+esc(self.path)+'">Refresh status</a></p>'
                notes = ('<details><summary>Detected local hardware and tools</summary><dl><dt>GPU hardware (MiB)</dt><dd>'+display(discovered['gpu'])+
                         '</dd><dt>Kubernetes contexts</dt><dd>'+display(discovered['contexts'])+'</dd><dt>Minikube profiles</dt><dd>'+display(discovered['profiles'])+'</dd></dl></details>')
                saved = saved_registration(cid, controller)
                pairing_panel = ""
                if not saved and not app.staged_token(scope) and not candidate.get("approved"):
                    pairing_panel = '<section><h2>Securely pair this connection</h2><p>No registration token needs to be copied. Verify the controller CA and request approval.</p>'
                    if candidate.get("challenge") and worker.ID.fullmatch(candidate["challenge"]):
                        link = controller.rstrip("/") + "/cluster-pair?" + urlencode({"challenge": candidate["challenge"]})
                        pairing_panel += '<p>Enter this code in the controller: <strong>'+esc(pairing_api.code(candidate))+'</strong></p><p><a href="'+esc(link)+'" target="_blank" rel="noopener noreferrer">Approve on the controller</a></p><p>After approval, return here and check pairing. Expired requests can be renewed.</p>'
                    pairing_panel += form_open()+hidden_coordinates()+'<p><label>Verified controller CA <input name="ca" value="'+esc(candidate.get("ca",draft.get("ca",pairing_api.DEFAULT_CA)))+'" required></label></p>'+button('pair','Check pairing / request approval' if candidate else 'Request secure pairing')+'</form></section>'
                if mode != 'gpu':
                    choices = [v for v in (discovered['contexts'] or []) if selected_context_safe(v,discovered)]
                    selected = draft.get('context') or (discovered.get('current') if discovered.get('current') in choices else '')
                    options = '<option value="" disabled'+(' selected' if len(choices)!=1 and not saved and selected not in choices else '')+'>Choose a detected cluster</option>'
                    if saved:
                        options += '<option value="__tb_resume__" selected>Resume a previously configured connection</option>'
                    for context in choices:
                        options += '<option value="'+esc(context)+'"'+(' selected' if not saved and (context==selected or (not selected and len(choices)==1)) else '')+'>'+esc(context)+'</option>'
                    notice = '' if choices or saved else '<p>No clusters detected. Set up a GPU workspace below, or configure a cluster and refresh.</p>'
                    body = ('<h1>Connect a Kubernetes cluster</h1><p>Choose an existing cluster and approve its local setup below. The assistant creates an unused restricted namespace and a renewable, scoped user service. Existing workloads are kept.</p>'+status+pairing_panel+
                            '<section><h2>Choose and connect</h2>'+notice+form_open()+
                            '<p><label>Kubernetes context <select name="context" required>'+options+'</select></label></p>'+
                            '<p><label><input type="checkbox" name="gpu" value="1"'+(' checked' if draft.get('gpu',mode=='ai-cluster') else '')+'> Enable aggregate GPU reporting (read-only node listing)</label></p>'+
                            coordinates()+credentials()+
                            '<p>By continuing, you approve creating an unused dedicated namespace, restricted Kubernetes permissions and a persistent local user service. No administrator kubeconfig or secret is uploaded.</p>'+
                            button('connect-cluster','Approve and connect',not choices and not saved)+'</form></section>'+
                            mode_link('gpu',cid,controller,'Set up a new GPU workspace instead'))
                else:
                    config = Path.home()/'.kube/tunnelbun-tunnelbun-gpu.config'
                    existing,ready = workspace_state(discovered,config)
                    recoverable = can_recover(discovered,config)
                    _,guidance = recommended_step(job,existing,ready,recoverable)
                    body = ('<h1>Set up private AI on this computer</h1><p class="next"><strong>Next:</strong> '+esc(guidance)+'</p>'+status+pairing_panel+
                            '<section><h2>1. Prepare the workspace</h2>')
                    if ready:
                        body += '<p>Existing workspace detected. Connect it directly, or repair its private API connection if setup was interrupted. No cluster is recreated.</p>'+form_open()+hidden_coordinates()+button('recover','Repair workspace connection')+'</form>'
                    elif existing and not recoverable:
                        body += '<p>An existing profile needs repair. It will not be recreated or adopted automatically.</p>'
                    else:
                        action = 'recover' if recoverable else 'create'
                        explanation = 'Recover the verified existing context without changing the cluster.' if recoverable else 'Create a loopback-only NVIDIA Minikube workspace with restricted policy. This may download the pinned Minikube release and cluster images; it never installs host packages or restarts Docker.'
                        body += '<p>'+explanation+'</p>'
                        if action == 'create' and discovered.get('local_gpu_absent') and (config.exists() or config.with_suffix('.owned').exists()):
                            body += '<aside>The previous GPU cluster is gone. Creating a workspace will first remove its obsolete dedicated connection files.</aside>'
                        if action == 'create' and app.bpf_preflight is not None:
                            if app.bpf_preflight['hardened']:
                                body += '<aside>Kernel BPF hardening was enabled when the assistant started. Use an existing GPU-capable cluster, or restart after your administrator has verified compatibility. Tunnelbun does not change this setting.</aside>'
                            else:
                                body += '<p>Kernel compatibility was verified in the terminal. If the check is no longer fresh, restart the GPU assistant.</p>'
                        body += form_open()+hidden_coordinates()+button(action)+'</form>'
                    body += '<p><strong>Detected graphics hardware:</strong> '+display(discovered['gpu'])+'</p>'
                    body += ('<details><summary>GPU prerequisites and checks</summary><p>For a new workspace, start <code>make provision-local MODE=gpu</code> to check kernel compatibility in the terminal. If NVIDIA host graphics support is not ready, use <code>make provision-local-gpu</code> instead. Browser actions never invoke sudo or change kernel hardening.</p>'+
                             form_open()+hidden_coordinates()+button('prepare','Check host graphics support')+' '+button('verify','Check workspace GPU',not ready)+'</form></details></section>'+
                             '<section><h2>2. Connect the workspace</h2>'+form_open()+coordinates()+credentials()+
                             '<p>Approve the dedicated cluster connection, restricted application namespace, read-only GPU inventory and local user service.</p>'+
                             button('connect','Approve and connect',not ready)+'</form></section>'+
                             mode_link('ai-cluster',cid,controller,'Use an existing Kubernetes cluster instead'))
                if cid and controller and (job['stages'].get('connect') == 'succeeded' or job['stages'].get('connect-cluster') == 'succeeded'):
                    path = '/quickstart-ai?' + urlencode({'connector':cid,'guided':'1'}) if mode in ('gpu','ai-cluster') else '/applications?' + urlencode({'connector':cid})
                    body = ('<section class="next"><h2>Local connection completed</h2><p>Check the controller for a fresh connector report and continue. If you had already selected a model, return to the original Private AI tab to preserve your choices.</p><p><a href="'+esc(controller.rstrip('/')+path)+'" rel="noreferrer">Check connection and continue</a></p></section>'+body)
                if cid and controller and saved:
                    body += ('<details><summary>Manage this existing connection</summary><p>These actions use only the saved connector identity, original Kubernetes configuration and verified controller. Renew and generated-credential setup restart the local connector service. Generated credentials grant create-only Secret access in this connector’s namespace. Stop does not delete workloads.</p>'+
                             form_open()+hidden_coordinates()+button('check')+' '+button('repair')+' '+button('reporting')+' '+button('credentials')+' '+button('stop')+'</form></details>')
                if busy:
                    body += form_open()+hidden_coordinates()+'<button name="action" value="cancel">Cancel local operation</button><p>Cancellation stops the worker, not resources already created. Resume after checking actual state.</p></form>'
                if partial:
                    body += '<aside><strong>Interrupted connection found.</strong> Resume with the original context and GPU reporting selection. Setup resources are verified against the private receipt; unrelated or changed resources are not adopted.</aside>'
                body += notes+'<p>Approvals occur in this authorised local browser. The assistant never accepts controller commands.</p>'
                body += form_open()+'<button name="action" value="lock">Lock local assistant</button></form>'
                # no-referrer makes native HTML form submissions carry a null
                # Origin. Only the authenticated document needs same-origin
                # referrers; the one-use bootstrap redirect still suppresses
                # the entire authorisation URL, including its secret key.
                return self.reply(200,page("Tunnelbun local setup",body,refresh=busy),referrer_policy='same-origin')

            def do_POST(self):
                if not self.valid():
                    return self.wrong_address()
                if not self.is_authorized():
                    return self.locked()
                if self.path!='/' or self.headers.get('Content-Type')!='application/x-www-form-urlencoded':
                    return self.rejected_form('This was not a valid local setup form.')
                # Do not accept missing, null or foreign origins. A valid
                # local document supplies an exact Origin on native POST.
                if self.headers.get('Origin')!='http://'+host:
                    return self.rejected_form('The browser could not verify that this form came from the local assistant. Refresh the setup page and try again.')
                try:
                    length = int(self.headers.get('Content-Length','0'))
                    if not 0 < length <= 8192:
                        raise ValueError()
                    fields = parse_qs(self.rfile.read(length).decode(),max_num_fields=9,strict_parsing=True,keep_blank_values=True)
                    if not {'csrf','action'}<=set(fields) or not set(fields)<={'csrf','action','connector','controller','mode','context','gpu','token','ca'} or any(len(v)!=1 for v in fields.values()) or not secrets.compare_digest(fields['csrf'][0],app.token):
                        raise ValueError()
                except (ValueError,UnicodeError,TypeError):
                    return self.rejected_form('This form is invalid or out of date. Refresh the local assistant before submitting again.')
                esc = lambda x: html.escape(x, quote=True)
                f = lambda key, default='': fields.get(key,[default])[0]
                action,mode = f('action'),f('mode',app.default_mode)
                if action=='lock':
                    app.revoke()
                    return self.redirect('/', 'tb_local=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0')
                if mode not in ('gpu','cluster','ai-cluster') or action not in ACTIONS and action not in ('pair','cancel'):
                    return self.reply(400,'Invalid setup action.')
                if action=='connect' and mode!='gpu' or action=='connect-cluster' and mode=='gpu' or action in worker.HARDWARE_ACTIONS and mode!='gpu':
                    return self.reply(400,'Invalid setup mode.')
                try:
                    coords = pairing_details(f('connector'),f('controller')) if f('connector') or f('controller') else None
                    if action == 'cancel':
                        if not app.cancel(self.headers.get('Cookie',''),coords):
                            return self.reply(409,'No local operation to cancel.')
                        return self.redirect('/?'+urlencode({'mode':mode,**({'connector':coords[0],'controller':coords[1]} if coords else {})}))
                    if action == 'pair':
                        if not coords or any(f(k) for k in ('token','context','gpu')):
                            raise ValueError()
                        with app.lock:
                            if not app.authorized(self.headers.get('Cookie','')) or app.job['status'] in ('pending','running'):
                                return self.reply(409,'Pairing unavailable while another operation is pending.')
                            try:
                                ca = worker.verify_ca(f('ca'))
                                pairing_api.begin(app.directory, coords, ca)
                                previous = app.draft if app.draft.get('scope') == list(coords) else {}
                                app.remember(coords,mode,previous.get('context',''),previous.get('gpu',mode=='ai-cluster'),ca)
                            except urllib.error.HTTPError as exc:
                                if exc.code == 403:
                                    message = 'This registration is not pending pairing. After an upgrade, reuse its saved connector or original token. If neither is available, revoke the old registration in Applications and register a replacement using the existing GPU workspace.'
                                elif exc.code == 404:
                                    message = 'The controller does not expose the pairing endpoint. Upgrade the controller and restart this assistant.'
                                elif exc.code == 429:
                                    message = 'Too many pairing attempts. Wait a minute and retry.'
                                else:
                                    message = 'The controller rejected the pairing request (HTTP '+str(exc.code)+'). Check controller health and retry.'
                                return self.reply(400,page('Pairing unavailable','<h1>Pairing unavailable</h1><p>'+esc(message)+'</p><p><a href="'+esc(coords[1]+'/applications?connector='+coords[0])+'">Open connection diagnostics</a></p>'+mode_link(mode,*coords,'Return to setup')))
                            except (urllib.error.URLError, ssl.SSLError):
                                return self.reply(400,page('Controller unreachable','<h1>Controller connection could not be verified</h1><p>Check the controller address, network connection and trusted public CA. TLS verification has not been bypassed.</p>'+mode_link(mode,*coords,'Return to setup')))
                            except (OSError, ValueError, TypeError, KeyError):
                                return self.reply(400,page('Local pairing unavailable','<h1>Local pairing unavailable</h1><p>Check that the selected CA is a readable certificate and that the private local setup directory is accessible.</p>'+mode_link(mode,*coords,'Return to setup')))
                        return self.redirect('/?'+urlencode({'mode':mode,'connector':coords[0],'controller':coords[1]}))
                    if action in worker.CONNECT_ACTIONS and not coords:
                        raise ValueError()
                    if action in ('connect','connect-cluster') and not f('token') and not app.staged_token(coords) and not app.pairing_credential(coords).get('approved') and not saved_registration(*coords):
                        return self.reply(400, page('Registration token required', '<h1>Registration token required</h1><p>Securely pair from the setup page first, then approve and connect. For an older registration, use its original token or an explicit terminal-only token. No connection was started.</p>'+mode_link(mode, *coords, 'Return to this connection')))
                    discovered = app.discover()
                    context = ''
                    if action=='connect-cluster':
                        choice = f('context')
                        if not choice:
                            raise ValueError()
                        if choice == '__tb_resume__' and not saved_registration(*coords):
                            return self.reply(400, page('No saved connection', '<h1>No saved connection</h1><p>Select a detected cluster for first-time setup.</p>'+mode_link(mode, *coords, 'Choose a cluster')))
                        context = '' if choice=='__tb_resume__' else selected_context(choice,discovered)
                    if f('gpu') not in ('','1'):
                        raise ValueError()
                    if action in ('connect','connect-cluster') and not saved_registration(*coords):
                        partial = interrupted_selection(coords)
                        if partial and (partial['context'] != ('tunnelbun-gpu' if action=='connect' else context) or partial['gpu'] != (action=='connect' or f('gpu')=='1')):
                            return self.reply(409,page('Restore original selection','<h1>Resume the original selection</h1><p>This registration already began setup using another context or GPU reporting choice. Return to setup to resume those options without creating duplicate resources.</p>'+mode_link(mode,*coords,'Return to setup')))
                    if action not in ('connect','connect-cluster') and (f('token') or f('ca') or f('context') or f('gpu')):
                        raise ValueError()
                    config = Path.home()/'.kube/tunnelbun-tunnelbun-gpu.config'
                    existing,ready = workspace_state(discovered,config)
                    recoverable = can_recover(discovered,config)
                    if not action_allowed(action,existing,ready,recoverable):
                        return self.reply(409,'This step is not available yet. <a href="/">Return to setup</a>')
                    if not self.is_authorized():
                        return self.locked()
                    if coords and action in worker.HARDWARE_ACTIONS:
                        with app.lock:
                            if app.job['status'] not in ('pending','running'):
                                app.remember(coords,mode,ca=app.draft.get('ca','') if app.draft.get('scope') == list(coords) else '')
                    if not app.request(action,coords if action in worker.CONNECT_ACTIONS else None,context,
                                       f('gpu')=='1',f('token'),f('ca'),session_cookie=self.headers.get('Cookie',''),mode=mode):
                        return self.reply(409,'Invalid action or operation already pending. <a href="/">Return to setup</a>')
                except OSError:
                    return self.reply(503,'Local checkpoint unavailable. Close and restart the assistant.')
                except ValueError:
                    return self.reply(400,'Choose a valid connection, context and registration details. <a href="/">Return</a>')
                q = {'mode':mode}
                if coords:
                    q.update(connector=coords[0],controller=coords[1])
                return self.redirect('/?'+urlencode(q))
        return Handler


def main():
    if os.getuid()==0 or not os.isatty(0):
        raise SystemExit('Run as your normal management user in an interactive terminal, not root.')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare-gpu',action='store_true',help='Perform one-time locally approved NVIDIA host preparation before browser authorisation')
    parser.add_argument('--connector', default=os.environ.get('TUNNELBUN_SETUP_CONNECTOR',''))
    parser.add_argument('--controller', default=os.environ.get('TUNNELBUN_SETUP_CONTROLLER',''))
    parser.add_argument('--mode', choices=('gpu','cluster','ai-cluster'), default=os.environ.get('TUNNELBUN_SETUP_MODE') or None)
    parser.add_argument('--register', action='store_true', default=os.environ.get('TUNNELBUN_SETUP_REGISTER')=='1', help='Prompt privately for the registration token')
    args=parser.parse_args()
    mode = args.mode or ('gpu' if args.prepare_gpu else 'cluster')
    if args.prepare_gpu and mode != 'gpu':
        parser.error('GPU host preparation requires GPU mode')
    try:
        pairing = pairing_details(args.connector,args.controller) if args.connector or args.controller else None
        if args.register and not pairing:
            raise ValueError()
    except ValueError:
        parser.error('Provide the exact connector ID and HTTPS controller address from Tunnelbun')
    import fcntl
    try:
        directory = private_provisioning_directory()
    except (OSError, RuntimeError):
        raise SystemExit('Could not secure ~/.config/tunnelbun. Check that it is a real directory owned by your user.') from None
    directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    if directory.is_symlink() or directory.stat().st_uid!=os.getuid() or directory.stat().st_mode & 0o077:
        raise SystemExit('Provisioning directory must be private and owned by the local user')
    fd=os.open(directory/'helper.lock',os.O_CREAT|os.O_NOFOLLOW|os.O_WRONLY,0o600)
    with os.fdopen(fd,'w') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit('The local assistant is already running. Use its active browser session or close it first.') from None
        if args.prepare_gpu:
            # No browser session exists yet. This is the only potentially
            # privileged step; the existing script requires explicit consent.
            result=subprocess.run(['/usr/bin/python3',str(ROOT/'gpu-setup.py'),'prepare-host'],cwd=ROOT.parent)
            if result.returncode:
                raise SystemExit('Host preparation did not complete. No browser session started.')
        registration_token = ''
        if args.register and not saved_registration(*pairing):
            print('Registering connection '+pairing[0]+' with '+pairing[1],flush=True)
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter('error', getpass.GetPassWarning)
                    registration_token = getpass.getpass('Paste registration token (hidden): ').strip()
            except (getpass.GetPassWarning, EOFError):
                raise SystemExit('A private interactive terminal is required. No registration token was accepted.') from None
            if not worker.ID.fullmatch(registration_token):
                raise SystemExit('Invalid registration token; use the exact token from the original registration tab.')
        app=Provisioner(directory,mode,pairing,registration_token)
        # An explicit GPU launch overrides a restored cluster-mode draft.
        if args.mode or args.prepare_gpu:
            app.default_mode = mode
        registration_token = ''
        # Only creation needs this check. Do not require sudo just to connect
        # or recover an existing dedicated workspace.
        config = Path.home()/'.kube/tunnelbun-tunnelbun-gpu.config'
        if app.default_mode == 'gpu' and not workspace_state(app.discover(), config)[0]:
            app.bpf_preflight = gpu_terminal_preflight()
        host='127.0.0.1:8765'
        server=ThreadingHTTPServer(('127.0.0.1',8765),app.handler(host))
        threading.Thread(target=server.serve_forever,daemon=True).start()
        print('Open this one-time local authorisation link on this computer within 10 minutes (loopback only):',flush=True)
        print('http://'+host+'/authorize?'+urlencode({'key':app.bootstrap}),flush=True)
        print(('This link opens the selected registration directly. Approve and connect in the browser.' if pairing else 'Then open the registration-specific setup link from the dashboard in the same browser.')+' The session lasts up to four hours. Close this terminal to end local authority.',flush=True)
        def stop(signum, frame):
            raise KeyboardInterrupt()
        signal.signal(signal.SIGTERM,stop)
        signal.signal(signal.SIGHUP,stop)
        try:
            while True:
                app.process()
        except KeyboardInterrupt:
            pass
        finally:
            app.revoke()
            server.shutdown()
            server.server_close()

if __name__=='__main__':
    main()
