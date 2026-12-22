#!/usr/bin/env python3
"""Real-process acceptance journeys with synthetic data and no external services."""
import argparse
import base64
import contextlib
import html
import http.cookiejar
import io
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def fixture_env(root):
    # No inherited API keys, production DB credentials, kubeconfig or proxies.
    return {"PATH": os.environ["PATH"], "HOME": str(root), "LANG": "C.UTF-8",
            "XDG_CONFIG_HOME": str(root / "config"), "XDG_CACHE_HOME": str(root / "cache"),
            "XDG_DATA_HOME": str(root / "data"), "NO_PROXY": "127.0.0.1",
            "PYTHONUNBUFFERED": "1"}


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    def __init__(self, base, ca=None):
        self.base = base
        handlers = [urllib.request.ProxyHandler({}), NoRedirect(),
                    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())]
        if ca:
            handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca))))
        self.opener = urllib.request.build_opener(*handlers)

    def request(self, path, *, form=None, obj=None, data=None, headers=None, status=200, method=None):
        check(path.startswith("/") and not path.startswith("//"), "invalid fixture path")
        headers = dict(headers or {})
        if form is not None:
            data = urllib.parse.urlencode(form, doseq=True).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if obj is not None:
            data = json.dumps(obj).encode()
            headers["Content-Type"] = "application/json"
        if data is not None:
            headers.setdefault("Origin", self.base)
        request = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            response = self.opener.open(request, timeout=10)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            body = response.read(64 << 20)
            check(response.code == status, f"{method or ('POST' if data is not None else 'GET')} {path.split('?')[0]}: expected {status}, got {response.code}")
            return body, response.headers

    def page(self, path):
        return self.request(path)[0].decode()

    def form(self, path, values, status=303, csrf=None):
        if csrf is None:
            csrf = token(self.page(path))
        return self.request(path, form=dict(values, csrf=csrf), status=status)


def token(page):
    match = re.search(r'name="csrf"\s+value="([^"]+)"', page)
    check(match is not None, "CSRF field missing")
    return html.unescape(match[1])


@contextlib.contextmanager
def process(binary, args, root, env, client, health):
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen([str(binary), *args], cwd=root, env=env, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 30
            while True:
                check(proc.poll() is None, "fixture process exited during startup")
                try:
                    client.request(health)
                    break
                except (OSError, AssertionError):
                    check(time.monotonic() < deadline, "fixture health check timed out")
                    time.sleep(.1)
            yield
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=10)


def tunnelbun(binary):
    with tempfile.TemporaryDirectory(prefix="tunnelbun-acceptance-") as d:
        root = Path(d)
        password = secrets.token_urlsafe(32)
        pw = root / "password"
        pw.write_text(password)
        pw.chmod(0o600)
        cert, key = root / "ca.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(key), "-out", str(cert), "-days", "1",
                        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        p = port()
        base = f"https://127.0.0.1:{p}"
        env = fixture_env(root)
        env.update(LOCAL_MODE="false", BASE_URL=base, LISTEN_ADDR=f"127.0.0.1:{p}",
                   DATABASE_DRIVER="sqlite", STATE_FILE=str(root / "state.sqlite3"),
                   BOOTSTRAP_USER="admin", BOOTSTRAP_PASSWORD_FILE=str(pw),
                   TLS_CERT_FILE=str(cert), TLS_KEY_FILE=str(key), TURN_CONFIG_FILE="")
        c = Client(base, cert)

        def login():
            page = c.page("/login")
            c.form("/login", {"username": "admin", "password": password}, csrf=token(page))
            check("Overview" in c.page("/"), "admin login failed")

        def auth(secret):
            return {"Authorization": "Bearer " + secret}

        def api(secret, name, args, status=200):
            b, _ = c.request("/api/v1/automation/" + name, obj=args, headers=auth(secret), status=status)
            return json.loads(b) if status == 200 else None

        def call(secret, method, params=None, status=200, notification=False):
            obj = {"jsonrpc": "2.0", "method": method, "params": params or {}}
            if not notification:
                obj["id"] = 42
            b, _ = c.request("/mcp", obj=obj, headers=auth(secret), status=status)
            if status == 200:
                reply = json.loads(b)
                check(reply["id"] == 42 and reply["jsonrpc"] == "2.0" and "result" in reply, "invalid MCP response")
                return reply["result"]

        def create(scope, name):
            page = c.page("/automation")
            body, _ = c.form("/automation", {"action": "create", "scope": scope, "network": "e2e-home",
                                               "name": name, "days": "1"}, status=200, csrf=token(page))
            page = body.decode()
            m = re.search(r'<textarea[^>]+aria-label="Copyable text"[^>]*>([^<]+)</textarea>', page)
            if m is None:
                m = re.search(r'<code\s+class="secret">([^<]+)</code>', page)
            if m is None:
                m = re.search(r'<pre>([A-Za-z0-9_-]{43})</pre>', page)
            check(m is not None, "automation key not issued")
            ids = re.findall(r'name="id"\s+value="([^"]+)"', page)
            check(ids, "automation key identity missing")
            # Identify the key in the row containing the chosen name, not by list order.
            row = re.search(r'<strong>' + re.escape(name) + r'</strong>.*?name="id"\s+value="([^"]+)"', page, re.S)
            check(row is not None, "new key row missing")
            return html.unescape(m[1]).strip(), row[1]

        with process(binary, [], root, env, c, "/healthz"):
            login()
            c.form("/networks/create", {"id": "e2e-home", "name": "E2E home"}, csrf=token(c.page("/networks")))
            c.form("/networks/create", {"id": "e2e-other", "name": "E2E other"}, csrf=token(c.page("/networks")))
            # Issue an invitation and enroll a synthetic device via the real API.
            invite, _ = c.form("/invites", {"network": "e2e-home"}, csrf=token(c.page("/networks/e2e-home")), status=200)
            m = re.search(r'<code\s+class="secret">([^<]+)</code>', invite.decode())
            check(m is not None, "join invitation missing")
            join, _ = c.request("/api/v1/join", obj={"Name": "e2e-device", "PublicKey": base64.b64encode(bytes(range(1,33))).decode(), "Endpoint": ""}, headers=auth(m[1]))
            node = json.loads(join)
            c.request("/api/v1/nodes/" + node["ID"] + "/config", headers=auth(node["Token"]))
            read, rid = create("read", "e2e-reader")
            operator, oid = create("network", "e2e-operator")
            init = call(read, "initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "acceptance", "version": "1"}})
            check(init["serverInfo"]["name"] == "tunnelbun", "MCP server identity")
            call(read, "notifications/initialized", status=202, notification=True)
            tools = {t["name"] for t in call(read, "tools/list")["tools"]}
            rest_tools = json.loads(c.request("/api/v1/automation/tools", headers=auth(read))[0])
            spec = json.loads(c.request("/api/v1/automation/openapi.json", headers=auth(read))[0])
            check("/api/v1/automation/network_status" in spec["paths"] and "/api/v1/automation/set_dns_policy" not in spec["paths"], "OpenAPI scope mismatch")
            c.request("/api/v1/automation/metrics", headers=auth(read))
            check(tools == {t["name"] for t in rest_tools["tools"]} and "set_dns_policy" not in tools and "network_status" in tools, "REST/MCP scope mismatch")
            r = call(read, "tools/call", {"name": "list_devices", "arguments": {}})
            check(not r["isError"] and any(n["name"] == "e2e-device" for n in json.loads(r["content"][0]["text"])), "MCP did not see enrolled device")
            api(read, "set_dns_policy", {"block": "example.test", "allow": "", "confirm": "e2e-home"}, 403)
            check(call(read, "tools/call", {"name": "set_dns_policy", "arguments": {"block":"example.test","allow":"","confirm":"e2e-home"}})["isError"], "MCP scope bypass")
            api(operator, "set_dns_policy", {"block": "example.test", "allow": "", "confirm": "e2e-other"}, 400)
            check(api(operator, "set_dns_policy", {"block": "example.test", "allow": "", "confirm": "e2e-home"})["saved"], "DNS policy mutation failed")
            check("example.test" in json.dumps(call(read, "tools/call", {"name": "dns_policy", "arguments": {}})), "MCP did not observe REST mutation")
            c.request("/api/v1/automation/network_status", obj={}, status=401)
            c.request("/api/v1/automation/network_status", obj={}, headers=dict(auth(read), Origin="https://foreign.invalid"), status=403)
            print("PASS: HTTPS login, network creation, invitation, device API, REST/MCP scope and shared DNS state")
            controller_read, crid = create("controller-read", "e2e-controller-reader")
            controller_write, cwid = create("controller", "e2e-controller-operator")
            api(read, "list_networks", {}, 403)
            api(controller_read, "create_network", {}, 403)
            def rpc_tool(secret, name, args):
                result = call(secret, "tools/call", {"name": name, "arguments": args})
                check(not result["isError"], "controller MCP call failed: " + name)
                return json.loads(result["content"][0]["text"])
            check(any(n["network"]["ID"] == "e2e-other" for n in rpc_tool(controller_read, "list_networks", {})), "controller inventory incomplete")
            api(controller_write, "create_network", {"network":"e2e-api", "name":"API network", "description":"", "prefix":"10.223.0.0/24", "prefix6":""})
            check("API network" in c.page("/networks"), "REST-created network missing from UI")
            rpc_tool(controller_write, "replace_network_dns", {"network":"e2e-api", "block":"api.example.test", "allow":"", "confirm":"e2e-api"})
            check("api.example.test" in json.dumps(api(controller_read, "network_policy", {"network":"e2e-api"})), "REST did not observe MCP change")
            reg = rpc_tool(controller_write, "register_cluster", {"name":"e2e-api-cluster"})
            check(reg["pairing_required"] and reg["id"] in json.dumps(api(controller_read, "compute_inventory", {})), "registered connector not visible")
            check("e2e-api-cluster" in c.page("/applications"), "MCP-created connector missing from UI")
            api(controller_write, "restart_application", {"connector":reg["id"],"name":"app","uid":"stale","confirm":"app"},409)
            print("PASS: controller-wide scope isolation; REST/MCP/UI state continuity and pending pairing")
            initial_events = json.dumps(json.loads(c.request("/audit/export")[0])["network_events"])
            initial_audit_ok = "automation.tool.denied" in initial_events and "automation.tool.success" in initial_events
            check(read not in initial_events and operator not in initial_events, "live audit leaked raw bearer token")
        # Persistence and revocation across a real restart.
        c = Client(base, cert)
        with process(binary, [], root, env, c, "/healthz"):
            login()
            check("example.test" in json.dumps(api(read, "dns_policy", {})), "DNS state lost on restart")
            c.form("/automation", {"action": "revoke", "id": rid}, status=200)
            api(read, "network_status", {}, 401)
            call(read, "tools/list", status=401)
            c.form("/automation", {"action": "revoke", "id": oid}, status=200)
            api(operator, "network_status", {}, 401)
            check("e2e-api" in json.dumps(api(controller_read, "list_networks", {})), "controller-wide scope or network lost on restart")
            api(controller_write, "delete_network", {"network":"e2e-api", "confirm":"e2e-api"})
            api(controller_write, "revoke_cluster", {"connector":reg["id"],"confirm":reg["id"]})
            for keyid in (crid,cwid):
                c.form("/automation", {"action":"revoke","id":keyid}, status=200)
            api(controller_read,"list_networks",{},401)
            call(controller_write,"tools/list",status=401)
            audit = json.loads(c.request("/audit/export")[0])
            events = json.dumps(audit["network_events"])
            audit_ok = "automation.tool.denied" in events and "automation.tool.success" in events
            check(read not in events and operator not in events, "audit leaked raw bearer token")
            print("PASS: SQLite restart and REST/MCP credential revocation")
            check(initial_audit_ok and audit_ok, "automation audit outcomes missing before or after restart")
            print("PASS: audited decisions without raw bearer secrets")


def identity(binary):
    import hashlib
    import hmac
    import struct
    with tempfile.TemporaryDirectory(prefix="tb-identity-e2e-") as d:
        root = Path(d)
        password = secrets.token_urlsafe(32)
        pw = root/"pw"
        pw.write_text(password)
        pw.chmod(0o600)
        cert,key = root/"ca.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(key),"-out",str(cert),"-days","1",
                        "-subj","/CN=127.0.0.1","-addext","subjectAltName=IP:127.0.0.1"],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
        p=port()
        base=f"https://127.0.0.1:{p}"
        c=Client(base,cert)
        env=fixture_env(root)
        env.update(LOCAL_MODE="false",BASE_URL=base,LISTEN_ADDR=f"127.0.0.1:{p}",DATABASE_DRIVER="sqlite",
                   STATE_FILE=str(root/"state.sqlite3"),BOOTSTRAP_USER="admin",BOOTSTRAP_PASSWORD_FILE=str(pw),
                   TLS_CERT_FILE=str(cert),TLS_KEY_FILE=str(key))
        def login(client,factor="",status=303):
            client.form("/login",{"username":"admin","password":password,"factor":factor},status=status)
        def issue(action,name):
            body,_=c.form("/automation",{"action":action,"scope":"read","name":name,"network":"e2e-identity","days":"1"},status=200)
            page=body.decode()
            secret=re.search(r'<textarea[^>]+aria-label="Copyable text"[^>]*>([^<]+)</textarea>',page) or re.search(r'<pre>([A-Za-z0-9_-]{43})</pre>',page)
            row=re.search(r'<strong>'+name+r'</strong>.*?name="id"\s+value="([^"]+)"',page,re.S)
            check(secret is not None and row is not None,"key issuance failed")
            return html.unescape(secret[1]).strip(),row[1]
        def api(secret,status):
            c.request("/api/v1/automation/network_status",obj={},headers={"Authorization":"Bearer "+secret},status=status)
        with process(binary,[],root,env,c,"/healthz"):
            login(c)
            c.form("/networks/create",{"id":"e2e-identity","name":"E2E identity"},csrf=token(c.page("/networks")))
            personal,_=issue("create","personal-fixture")
            service,sid=issue("service-create","service-fixture")
            api(personal,200)
            api(service,200)
            body,_=c.form("/account/security",{"action":"begin","password":password},status=200)
            page=body.decode()
            secret=re.search(r'<p class="secret"><code>([A-Z2-7]+)</code>',page)
            check(secret is not None,"authenticator secret missing")
            n=int(time.time())//30
            digest=hmac.new(base64.b32decode(secret[1]),struct.pack(">Q",n),hashlib.sha1).digest()
            offset=digest[-1]&15
            code=f"{(struct.unpack('>I',digest[offset:offset+4])[0]&0x7fffffff)%1000000:06d}"
            body,_=c.form("/account/security",{"action":"enable","password":password,"factor":code},csrf=token(page),status=200)
            codes=re.findall(r'<li><code>([a-f0-9]{32})</code></li>',body.decode())
            check(len(set(codes))==10,"recovery code issuance wrong")
            api(personal,401)
            api(service,200)
        # New process resets request-rate counters, not enrolled MFA or recovery state.
        c=Client(base,cert)
        with process(binary,[],root,env,c,"/healthz"):
            login(c,status=401)
            login(c,codes[0])
            check("Enabled" in c.page("/account/security"),"MFA enabled state missing")
            other=Client(base,cert)
            login(other,codes[0],401)
            c.form("/automation",{"action":"service-revoke","id":sid},status=200)
            api(service,401)
            print("PASS: authenticator enrollment, password-only denial, single-use recovery code, personal key invalidation, independent service identity and revoke")


def mcp(binary, root, env, job, selected):
    with tempfile.TemporaryFile() as log:
        p = subprocess.Popen([str(binary), "--mcp"], cwd=root, env=env,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log)
        try:
            def call(method, params, i):
                p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}).encode()+b"\n")
                p.stdin.flush()
                check(select.select([p.stdout], [], [], 15)[0], "MCP response timeout")
                r = json.loads(p.stdout.readline())
                check(r.get("id") == i and "result" in r, "invalid MCP exchange")
                return r["result"]
            check(call("initialize", {"protocolVersion":"2024-11-05"}, 1)["serverInfo"]["name"] == "pipkin", "MCP identity")
            p.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}\n')
            p.stdin.flush()
            tools = {t["name"] for t in call("tools/list", {}, 2)["tools"]}
            check("pipkin_review" in tools and "pipkin_jobs" in tools, "required tools absent")
            def tool(name, args, i):
                return call("tools/call", {"name":name,"arguments":args}, i)
            r = tool("pipkin_review", {"job": str(job)}, 3)
            check(not r.get("isError") and selected in r["content"][0]["text"], "MCP did not see web delivery")
            check(tool("pipkin_apply", {"job":str(job),"file":selected}, 4)["isError"], "unapproved MCP apply succeeded")
            check(tool("pipkin_review", {"job":str(root)}, 5)["isError"], "MCP escaped configured output directory")
        finally:
            p.stdin.close()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=5)


def pipkin(binary, zdr=False, browser_upload=False):
    with tempfile.TemporaryDirectory(prefix="pipkin-acceptance-") as d, contextlib.ExitStack() as stack:
        root = Path(d)
        workspace = root / "workspace"
        workspace.mkdir()
        (workspace / "host-sentinel.txt").write_text("unchanged")
        selected = []
        class Inference(BaseHTTPRequestHandler):
            def log_message(self, *_): pass
            def reply(self, body):
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            def do_GET(self):
                if self.path == "/v1/models":
                    self.reply({"data":[{"id":"fixture"}]})
                else:
                    self.send_error(404)
            def do_POST(self):
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path != "/v1/chat/completions" or data.get("model") != "fixture" or not selected:
                    self.send_error(400)
                    return
                changes = {"changes":[{"path":selected[0],"content":"approved\n","delete":False},
                                      {"path":selected[1],"content":"","delete":True},
                                      {"path":selected[2],"content":"rejected\n","delete":False}]}
                self.reply({"choices":[{"message":{"content":json.dumps(changes)},"finish_reason":"stop"}]})
        provider = stack.enter_context(ThreadingHTTPServer(("127.0.0.1",0), Inference))
        thread = threading.Thread(target=provider.serve_forever, daemon=True)
        thread.start()
        stack.callback(thread.join, 5)
        stack.callback(provider.shutdown)
        base = f"http://127.0.0.1:{port()}"
        endpoint = f"http://127.0.0.1:{provider.server_port}/v1"
        c = Client(base)
        env = fixture_env(root)
        env.update(LISTEN_URL=base, PIPKIN_PROVIDER="vllm", PIPKIN_BASE_URL=endpoint,
                   PIPKIN_MODEL="fixture", PIPKIN_CONFIG=str(root/"config.json"),
                   PIPKIN_OUTPUT_DIR=str(root/"outputs"), PIPKIN_ENV_FILE=os.devnull)
        if zdr:
            ram = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/dev/shm")))
            env.update(PIPKIN_RETENTION="zdr", PIPKIN_ZDR_BASE_URL=endpoint,
                       PIPKIN_ZDR_TMPFS=str(ram), PIPKIN_ZDR_WEB_IMPORT="1")
            result = subprocess.run([str(binary),"--retention-status"], env=env, cwd=root,
                                    capture_output=True, timeout=20)
            if result.returncode != 0:
                print("BLOCKED: native ZDR preflight failed; requires Landlock and no swap")
                raise SystemExit(77)
            check(json.loads(result.stdout)["filesystem_write_confinement"], "native confinement missing")
        def upload(csrf, entries):
            boundary = "e2e-" + secrets.token_hex(16)
            body = f'--{boundary}\r\nContent-Disposition: form-data; name="csrf"\r\n\r\n{csrf}\r\n'.encode()
            for name, value in entries:
                body += f'--{boundary}\r\nContent-Disposition: form-data; name="files"; filename="{name}"\r\n\r\n{value}\r\n'.encode()
            body += f"--{boundary}--\r\n".encode()
            return body, {"Content-Type":"multipart/form-data; boundary="+boundary}
        with process(binary, ["--web",str(workspace)], root, env, c, "/"):
            csrf = token(c.page("/"))
            body, headers = upload(csrf, [("../outside","bad")])
            c.request("/workspace/import", data=body, headers=headers, status=400)
            if browser_upload:
                from playwright.sync_api import sync_playwright
                folder=root/"folder"
                folder.mkdir()
                for name,value in (("main.txt","original"),("delete.txt","delete"),("reject.txt","keep")):
                    (folder/name).write_text(value)
                with sync_playwright() as pw:
                    launch={"headless":True}
                    if os.getenv("PIPKIN_CHROMIUM"):
                        launch["executable_path"]=os.environ["PIPKIN_CHROMIUM"]
                    browser=pw.chromium.launch(**launch)
                    try:
                        page=browser.new_page()
                        check(page.goto(base).status==200,"browser workspace unavailable")
                        page.locator("#workspace-folder").set_input_files(str(folder))
                        with page.expect_response(lambda r:r.request.method=="POST" and r.url.endswith("/workspace/import")) as form:
                            page.get_by_role("button",name="Upload folder",exact=True).click()
                        check(form.value.status==303,"native folder upload failed")
                    finally:
                        browser.close()
                print("PASS: Chromium native directory upload (multipart paths preserved)")
            else:
                body, headers = upload(csrf, [("folder/main.txt","original"),("folder/delete.txt","delete"),("folder/reject.txt","keep")])
                c.request("/workspace/import", data=body, headers=headers, status=303)
            page = c.page("/")
            project = re.search(r'project-[0-9]+/files/folder/main.txt', page)
            check(project is not None, "import not visible in picker")
            prefix = project[0].rsplit("/",1)[0]
            selected.extend(prefix+"/"+x for x in ("main.txt","delete.txt","reject.txt"))
            _, headers = c.form("/submit", {"files":selected,"prompt":"Modify the fixture"}, csrf=csrf)
            review = headers["Location"]
            job = urllib.parse.parse_qs(urllib.parse.urlsplit(review).query)["job"][0]
            deadline = time.monotonic()+30
            while "3 pending" not in c.page(review):
                check(time.monotonic()<deadline,"delivery did not complete")
                time.sleep(.1)
            if not zdr:
                mcp(binary, workspace, env, root/"outputs"/"jobs"/job, selected[0])
                print("PASS: stdio MCP reviewed web-created delivery; unapproved apply and out-of-scope job refused")
            def decision(action, rev, path=None):
                f = {"job":job,"action":action,"revision":str(rev)}
                if path: f["path"]=path
                c.form("/decision", f, csrf=csrf)
            decision("approve-all",0)
            decision("reject",1,selected[2])
            c.form("/workspace/changes",{"job":job,"revision":"1","confirm":"EXPORT"},status=409,csrf=csrf)
            data, headers = c.form("/workspace/changes",{"job":job,"revision":"2","confirm":"EXPORT"},status=200,csrf=csrf)
            check(headers["Cache-Control"]=="no-store","download caching enabled")
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                check(set(z.namelist())=={"changes.json","files/"+selected[0]},"rejected or deleted content leaked into export")
                check(any(x["operation"]=="deleted" for x in json.loads(z.read("changes.json"))),"delete manifest missing")
            c.form("/copy",{"job":job,"revision":"2","confirm":"COPY"},csrf=csrf)
            project = prefix.split("/")[0]
            data, _ = c.form("/workspace/project",{"project":project,"action":"download"},status=200,csrf=csrf)
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                check(z.read("folder/main.txt")==b"approved\n" and z.read("folder/reject.txt")==b"keep" and "folder/delete.txt" not in z.namelist(),"applied project contents differ")
            print("PASS: upload, provider API delivery, review, explicit download, apply and rejected/deleted files")
            if zdr:
                c.form("/workspace/project",{"project":project,"action":"remove","confirm":project},csrf=csrf)
        check((workspace/"host-sentinel.txt").read_text()=="unchanged","host sentinel changed")
        if zdr:
            check(not list(ram.iterdir()) and not (root/"outputs").exists(),"ZDR retained session files")
            print("PASS: native ZDR session cleanup and no persistent output")
        else:
            with process(binary, ["--web",str(workspace)], root, env, c, "/"):
                page = c.page("/")
                check(project in page,"standard workspace lost on process restart")
                csrf = token(page)
                c.form("/workspace/project",{"project":project,"action":"remove","confirm":"wrong"},status=400,csrf=csrf)
                c.form("/workspace/project",{"project":project,"action":"remove","confirm":project},csrf=csrf)
                check(not (workspace/project).exists(),"project removal failed")
                check("job-" in c.page("/"),"delivery history lost")
            print("PASS: standard restart persistence, exact removal confirmation and retained review history")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("journey", choices=["tunnelbun","identity","pipkin","zdr","browser-upload"])
    p.add_argument("binary", type=Path)
    a = p.parse_args()
    if a.journey == "tunnelbun": tunnelbun(a.binary.resolve())
    elif a.journey == "identity": identity(a.binary.resolve())
    else: pipkin(a.binary.resolve(), a.journey == "zdr", a.journey == "browser-upload")
