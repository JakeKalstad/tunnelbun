#!/usr/bin/env python3
"""One-command user acceptance suite. Required failures and blockers fail the run."""
import argparse
import html
import hashlib
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent


def execute(command, cwd, env, log, timeout):
    start = time.monotonic()
    with log.open("w", encoding="utf-8") as out:
        try:
            proc = subprocess.Popen(command, cwd=cwd, env=env, stdout=out, stderr=subprocess.STDOUT,
                                    start_new_session=True)
        except OSError as exc:
            out.write(f"Could not start tool: {type(exc).__name__}\n")
            return "BLOCKED", time.monotonic()-start
        try:
            result = proc.wait(timeout=timeout)
            return ("PASS" if result == 0 else "BLOCKED" if result == 77 else "FAIL"), time.monotonic()-start
        except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
            out.write("\nRunner: test interrupted or timed out; terminating fixture process group.\n")
            out.flush()
            # Allow fixture finally blocks to run; then kill only this test's process group.
            for sig, wait in ((signal.SIGINT, 120 if "kube.py" in " ".join(command) else 10), (signal.SIGTERM, 5), (signal.SIGKILL, 2)):
                try:
                    os.killpg(proc.pid, sig)
                except ProcessLookupError:
                    break
                try:
                    proc.wait(timeout=wait)
                    break
                except subprocess.TimeoutExpired:
                    pass
            if isinstance(exc, KeyboardInterrupt):
                raise
            return "FAIL", time.monotonic()-start
        finally:
            # A broken test must not leave a child server running.
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass


def report(directory, results, profile):
    counts = {s: sum(r["status"] == s for r in results) for s in ("PASS","FAIL","BLOCKED","SKIP")}
    payload = {"profile": profile, "summary": counts, "cases": results,
               "exit_code": int(bool(counts["FAIL"] or counts["BLOCKED"]))}
    (directory/"report.json").write_text(json.dumps(payload, indent=2)+"\n")
    suite = ET.Element("testsuite", name="user-acceptance", tests=str(len(results)),
                       failures=str(counts["FAIL"]+counts["BLOCKED"]), skipped=str(counts["SKIP"]),
                       time=f'{sum(x["seconds"] for x in results):.3f}')
    for r in results:
        case = ET.SubElement(suite,"testcase",name=r["name"],classname=r["layer"],time=f'{r["seconds"]:.3f}')
        if r["status"] in ("FAIL","BLOCKED"):
            ET.SubElement(case,"failure",message=r["status"]+": "+r["reason"])
        elif r["status"]=="SKIP":
            ET.SubElement(case,"skipped",message=r["reason"])
        ET.SubElement(case,"system-out").text = r["log"] or r["reason"]
    ET.ElementTree(suite).write(directory/"junit.xml",encoding="utf-8",xml_declaration=True)
    rows = []
    for r in results:
        link = f'<a href="{html.escape(r["log"],quote=True)}">Log</a>' if r["log"] else ""
        rows.append(f'<tr><td>{html.escape(r["name"])}</td><td>{html.escape(r["layer"])}</td><td class="{r["status"]}">{r["status"]}</td><td>{r["seconds"]:.1f}s</td><td>{html.escape(r["reason"])} {link}</td></tr>')
    summary = " · ".join(f"{n} {s.lower()}" for s,n in counts.items())
    (directory/"report.html").write_text("""<!doctype html><html lang="en"><meta charset="utf-8">
<title>User acceptance report</title><style>
body{font:16px system-ui;margin:2rem auto;max-width:1100px;padding:0 1rem;color:#263c35;background:#faf8f2}
table{width:100%;border-collapse:collapse;background:white}th,td{padding:.7rem;text-align:left;border-bottom:1px solid #ddd}
.PASS{color:#17613a;font-weight:bold}.FAIL,.BLOCKED{color:#a22326;font-weight:bold}.SKIP{color:#666}
</style><h1>User acceptance report</h1><p>""" + html.escape(profile+": "+summary) +
        "</p><table><thead><tr><th>Journey</th><th>Layer</th><th>Result</th><th>Time</th><th>Evidence</th></tr></thead><tbody>"+
        "".join(rows)+"</tbody></table><p>Fixture tests do not certify real network enforcement, GPU performance or third-party model quality.</p></html>")
    return payload



def bundle_report(directory):
    """Collect only runner reports and case logs, never fixture homes/state."""
    target = directory / "report.zip"
    fd, tmp = tempfile.mkstemp(prefix=".report-", dir=directory)
    os.close(fd)
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as archive:
            paths = [directory / name for name in ("report.html", "report.json", "junit.xml", "provenance.json")]
            logs = directory / "logs"
            if logs.is_dir() and not logs.is_symlink():
                paths.extend(sorted(logs.glob("*.log")))
            for path in paths:
                if path.is_file() and not path.is_symlink():
                    archive.write(path, path.relative_to(directory).as_posix())
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return target


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pipkin", type=Path, default=ROOT.parent/"pipkin",help="Pipkin source checkout")
    parser.add_argument("--product", choices=["all","tunnelbun","pipkin"],default="all",help="run only one product without the sibling checkout")
    parser.add_argument("--profile", choices=["standard","browser","live"],default="standard")
    parser.add_argument("--out",type=Path,default=ROOT/"test-reports",help="parent for fresh private run directory")
    parser.add_argument("--chromium",help="Chromium executable; defaults to system or Playwright browser")
    parser.add_argument("--tunnelbun-bin",type=Path,help="use explicitly provided binary instead of building Tunnelbun")
    parser.add_argument("--pipkin-bin",type=Path,help="use explicitly provided binary instead of building Pipkin")
    parser.add_argument("--only",action="append",default=[],help="select named case (repeatable); dependencies still run")
    parser.add_argument("--list",action="store_true")
    parser.add_argument("--kube-context",help="explicit disposable test context (live profile)")
    parser.add_argument("--pipkin-image",help="immutable sha256 image for live Kubernetes smoke")
    parser.add_argument("--allow-live-kube",action="store_true",help="allow unique test namespace, PVC and deployment")
    a=parser.parse_args()
    pip=a.pipkin.resolve()
    py=sys.executable
    # Keep profile requirements explicit. Missing dependencies never silently pass.
    plans = [
       ("tunnelbun-build","setup",ROOT,["make","controller","agent"],None,360),
       ("pipkin-build","setup",pip,["go","build","-buildvcs=false","-o","pipkin","./cmd/pipkin"],None,360),
       ("controller-api-mcp","real-process",ROOT,None,"tunnelbun-build",120),
       ("controller-identity","real-process",ROOT,None,"tunnelbun-build",120),
       ("controller-restart","real-process",ROOT,None,"tunnelbun-build",120),
       ("controller-go","component",ROOT,["go","test","./..."],None,600),
       ("controller-python","component",ROOT,[py,"-B","-m","unittest","discover","-s","tests","-p","test_*.py"],"tunnelbun-build",300),
       ("rtc-client","component",ROOT,None,None,120),
       ("pipkin-go","component",pip,["go","test","./..."],None,300),
       ("pipkin-cli-mcp","real-process",pip,None,"pipkin-build",300),
       ("pipkin-workspace","real-process",ROOT,None,"pipkin-build",120),
       ("pipkin-model-quickstart","fixture-provider",pip,None,"pipkin-build",180),
       ("pipkin-model-lab","component",pip,[py,"-B","-m","unittest","discover","-s","tests","-p","test_*.py"],None,300),
       ("controller-browser","browser",ROOT,None,"tunnelbun-build",180),
       ("provisioning-browser","browser-fixture",ROOT,None,None,120),
       ("pipkin-browser","browser",pip,None,"pipkin-build",180),
       ("pipkin-browser-workspace","browser",ROOT,None,"pipkin-build",180),
       ("pipkin-native-zdr","native-kernel",ROOT,None,"pipkin-build",120),
       ("kubernetes-persistence","live-kubernetes",ROOT,None,None,600),
    ]
    if a.list:
        for n,l,*_ in plans: print(f"{n:28} {l}")
        return 0
    names={p[0] for p in plans}
    if set(a.only)-names: parser.error("unknown --only case")
    if a.allow_live_kube and (a.profile!="live" or not a.kube_context or not a.pipkin_image):
        parser.error("--allow-live-kube requires live profile, --kube-context and --pipkin-image")
    if any(x in a.only for x in ("controller-browser","provisioning-browser","pipkin-browser","pipkin-browser-workspace")) and a.profile=="standard":
        parser.error("browser cases require --profile browser or live")
    if any(x in a.only for x in ("pipkin-native-zdr","kubernetes-persistence")) and a.profile!="live":
        parser.error("native cases require --profile live")
    selected=set(a.only)
    if not selected and a.product!="all":
        selected={name for name,_,_,_,_,_ in plans if (name.startswith("pipkin-") if a.product=="pipkin" else not name.startswith("pipkin-") and name!="kubernetes-persistence")}
    if selected:
        selected |= {dep for name,_,_,_,dep,_ in plans if name in selected and dep}
    a.out.mkdir(parents=True,exist_ok=True)
    directory=Path(tempfile.mkdtemp(prefix="run-",dir=a.out.resolve()))
    directory.chmod(0o700)
    logs=directory/"logs"; logs.mkdir(mode=0o700)
    fixture=directory/"fixture-home"; fixture.mkdir(mode=0o700)
    tbin=(a.tunnelbun_bin or ROOT/"bin/tunnelbun").resolve()
    pbin=(a.pipkin_bin or pip/"pipkin").resolve()
    # Explicit whitelist for toolchain knobs, no inherited runtime credentials.
    buildenv={k:v for k,v in os.environ.items() if k in (
        "PATH","HOME","LANG","LC_ALL","GOPATH","GOROOT","GOTOOLCHAIN","GOPROXY","GOSUMDB","GOCACHE","GOMODCACHE","CGO_ENABLED","CC","CXX","SSL_CERT_FILE","SSL_CERT_DIR","PLAYWRIGHT_BROWSERS_PATH")}
    env=dict(buildenv,HOME=str(fixture),XDG_CONFIG_HOME=str(fixture/"config"),
             XDG_CACHE_HOME=str(fixture/"cache"),XDG_DATA_HOME=str(fixture/"data"),
             PYTHONUNBUFFERED="1",PYTHONDONTWRITEBYTECODE="1",NO_PROXY="127.0.0.1,localhost")
    # Go may reuse compiler/module caches, not the user's application config.
    env.setdefault("GOPATH",str(Path.home()/"go"))
    env.setdefault("GOMODCACHE",str(Path(env["GOPATH"].split(os.pathsep)[0])/"pkg/mod"))
    env.setdefault("GOCACHE",str(Path.home()/".cache/go-build"))
    chromium=a.chromium
    # A temporary HOME must not hide the user-installed Playwright browser cache.
    env.setdefault("PLAYWRIGHT_BROWSERS_PATH",str(Path.home()/".cache/ms-playwright"))
    browser_checked=False
    browser_error=""
    def browser_probe():
        probe = "from playwright.sync_api import sync_playwright; import sys; p=sync_playwright().start(); b=p.chromium.launch(headless=True, executable_path=sys.argv[1] or None); b.close(); print(sys.argv[1] or p.chromium.executable_path); p.stop()"
        candidates=[a.chromium] if a.chromium else ["",shutil.which("chromium") or shutil.which("chromium-browser")]
        for candidate in candidates:
            if candidate is None: continue
            try:
                result=subprocess.run([py,"-c",probe,candidate],env=env,capture_output=True,text=True,timeout=35)
                if result.returncode==0 and Path(result.stdout.strip()).is_file():
                    return result.stdout.strip(),""
            except (OSError,subprocess.TimeoutExpired): pass
        return None,"Chromium could not launch; install Chromium via Playwright or specify --chromium"

    # Do not use fake browser rendering as evidence of actual navigation.
    results=[]; states={}
    provenance={"started_utc":datetime.now(timezone.utc).isoformat(),"profile":a.profile,
                "tunnelbun_source":str(ROOT),"pipkin_source":str(pip),"executables":{}}
    def record_binary(name):
        path=tbin if name=="tunnelbun-build" else pbin
        if path.is_file():
            with path.open("rb") as f:
                digest=hashlib.file_digest(f,"sha256").hexdigest() if hasattr(hashlib,"file_digest") else hashlib.sha256(f.read()).hexdigest()
            provenance["executables"][name]={"path":str(path),"sha256":digest,
                "prebuilt":bool(a.tunnelbun_bin if name=="tunnelbun-build" else a.pipkin_bin)}
        (directory/"provenance.json").write_text(json.dumps(provenance,indent=2)+"\n")

    def add(name, layer, status, seconds=0, reason="", log=""):
        r=dict(name=name,layer=layer,status=status,seconds=round(seconds,3),reason=reason,log=log)
        results.append(r); states[name]=status
        if name.endswith("-build") and status=="PASS": record_binary(name)
        print(f"{status:7} {name} {seconds:.1f}s {reason}",flush=True)
        report(directory,results,a.profile)
    def skipped(name,layer,reason): add(name,layer,"SKIP",reason=reason)
    try:
        for name,layer,cwd,cmd,dependency,timeout in plans:
            if selected and name not in selected:
                skipped(name,layer,"not selected"); continue
            if layer.startswith("browser") and a.profile=="standard":
                skipped(name,layer,"enable --profile browser"); continue
            if layer in ("native-kernel","live-kubernetes") and a.profile!="live":
                skipped(name,layer,"enable --profile live"); continue
            if dependency and states.get(dependency)!="PASS":
                add(name,layer,"BLOCKED",reason="required build did not pass"); continue
            if name=="tunnelbun-build" and a.tunnelbun_bin or name=="pipkin-build" and a.pipkin_bin:
                path=tbin if name=="tunnelbun-build" else pbin
                add(name,layer,"PASS" if path.is_file() and os.access(path,os.X_OK) else "BLOCKED",
                    reason="explicit prebuilt executable; source build not verified")
                continue
            if layer.startswith("browser"):
                if not browser_checked:
                    chromium,browser_error=browser_probe()
                    browser_checked=True
                    if chromium: env["PIPKIN_CHROMIUM"]=chromium
                if browser_error:
                    add(name,layer,"BLOCKED",reason=browser_error); continue
            if not cwd.is_dir():
                add(name,layer,"BLOCKED",reason="source checkout missing"); continue
            if name=="controller-api-mcp": cmd=[py,str(HERE/"journeys.py"),"tunnelbun",str(tbin)]
            elif name=="controller-identity": cmd=[py,str(HERE/"journeys.py"),"identity",str(tbin)]
            elif name=="controller-restart": cmd=[py,"tests/storage_smoke.py","--new",str(tbin)]
            elif name=="rtc-client": cmd=[py,str(HERE/"rtc_checks.py")]
            elif name=="pipkin-cli-mcp": cmd=[py,"tests/e2e.py",str(pbin)]
            elif name=="pipkin-workspace": cmd=[py,str(HERE/"journeys.py"),"pipkin",str(pbin)]
            elif name=="pipkin-model-quickstart": cmd=[py,"tests/quickstart_smoke.py",str(pbin)]
            elif name=="controller-browser": cmd=[py,str(HERE/"controller_browser.py"),str(tbin)]+([chromium] if chromium else [])
            elif name=="provisioning-browser": cmd=[py,"tests/provision_browser_smoke.py"]+(["--chromium",chromium] if chromium else [])
            elif name=="pipkin-browser": cmd=[py,"tests/browser_smoke.py",str(pbin)]
            elif name=="pipkin-browser-workspace": cmd=[py,str(HERE/"journeys.py"),"browser-upload",str(pbin)]
            elif name=="pipkin-native-zdr": cmd=[py,str(HERE/"journeys.py"),"zdr",str(pbin)]
            elif name=="kubernetes-persistence":
                if not a.allow_live_kube:
                    add(name,layer,"BLOCKED",reason="explicit live Kubernetes permission/context/image required"); continue
                if not shutil.which("kubectl"):
                    add(name,layer,"BLOCKED",reason="kubectl not installed"); continue
                cmd=[py,str(HERE/"kube.py"),"--context",a.kube_context,"--image",a.pipkin_image]
            if name=="pipkin-model-quickstart" and subprocess.run([py,"-c","import jsonschema,lark"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode:
                add(name,layer,"BLOCKED",reason="install Pipkin requirements-model-lab-core.txt into runner Python"); continue
            if layer.startswith("browser") and subprocess.run([py,"-c","import playwright"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode:
                add(name,layer,"BLOCKED",reason="install Playwright and Chromium"); continue
            log=logs/(name+".log")
            case_home=fixture/name
            case_home.mkdir(mode=0o700)
            case_env=dict(env,HOME=str(case_home),TMPDIR=str(case_home),
                          XDG_CONFIG_HOME=str(case_home/"config"),
                          XDG_CACHE_HOME=str(case_home/"cache"),XDG_DATA_HOME=str(case_home/"data"))
            if layer=="setup":
                case_env=dict(buildenv,TMPDIR=str(case_home))
            # Kubernetes credentials are used only in the explicitly opted-in live case.
            if name=="kubernetes-persistence":
                case_env=dict(case_env,HOME=os.environ["HOME"])
                if "KUBECONFIG" in os.environ: case_env["KUBECONFIG"]=os.environ["KUBECONFIG"]
            print("RUN    "+name,flush=True)
            status, seconds=execute(cmd,cwd,case_env,log,timeout)
            shutil.rmtree(case_home,ignore_errors=True)
            add(name,layer,status,seconds,"see log" if status!="PASS" else "",str(log.relative_to(directory)))
    finally:
        shutil.rmtree(fixture,ignore_errors=True)
        summary=report(directory,results,a.profile)
        (directory/"provenance.json").write_text(json.dumps(provenance,indent=2)+"\n")
        print("Report:",directory/"report.html",flush=True)
        print("Diagnostic bundle (review before sharing):",bundle_report(directory),flush=True)
    return summary["exit_code"]


if __name__=="__main__":
    sys.exit(main())
