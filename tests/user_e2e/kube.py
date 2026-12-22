#!/usr/bin/env python3
"""Explicit opt-in standard-mode Kubernetes PVC restart drill; no host or existing namespace changes."""
import argparse
import json
import os
import re
import secrets
import subprocess
import tempfile
import time
from pathlib import Path
from journeys import Client, check, port, token, process


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--context",required=True)
    p.add_argument("--image",required=True)
    a=p.parse_args()
    check(re.fullmatch(r"[A-Za-z0-9._-]+(?::[0-9]+)?",a.context),"invalid explicit context")
    check(re.fullmatch(r"[a-zA-Z0-9./_:-]+@sha256:[0-9a-f]{64}",a.image),"immutable image digest required")
    ns="tb-e2e-"+secrets.token_hex(8)
    owner=secrets.token_hex(16)
    uid=None
    def k(*args,data=None,timeout=30,namespace=True):
        cmd=["kubectl","--context",a.context,"--request-timeout=20s"]
        if namespace:cmd+=["-n",ns]
        result=subprocess.run(cmd+list(args),input=data,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
        check(result.returncode==0,"kubectl failed: "+args[0]+" "+args[1])
        return result.stdout
    def create(obj,namespace=True):
        return json.loads(k("create","-f","-","-o","json",data=json.dumps(obj),namespace=namespace))
    def meta(name,labels=None):
        return {"name":name,**({"labels":labels} if labels else {})}
    print("Planned isolated test namespace",ns,flush=True)
    try:
        n=create({"apiVersion":"v1","kind":"Namespace","metadata":meta(ns,{"tunnelbun.io/e2e":owner,"pod-security.kubernetes.io/enforce":"restricted"})},False)
        uid=n["metadata"]["uid"]
        print("Created isolated test namespace",ns,"UID",uid,flush=True)
        create({"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":meta("deny-all"),
                "spec":{"podSelector":{},"policyTypes":["Ingress","Egress"],"ingress":[],"egress":[]}})
        create({"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":meta("workspace"),
                "spec":{"accessModes":["ReadWriteOnce"],"resources":{"requests":{"storage":"1Gi"}}}})
        labels={"app":"pipkin-e2e"}
        create({"apiVersion":"apps/v1","kind":"Deployment","metadata":meta("pipkin-e2e"),
                "spec":{"replicas":1,"strategy":{"type":"Recreate"},"selector":{"matchLabels":labels},
                        "template":{"metadata":{"labels":labels},"spec":{
                            "automountServiceAccountToken":False,
                            "securityContext":{"runAsNonRoot":True,"runAsUser":1000,"runAsGroup":1000,"fsGroup":1000,"seccompProfile":{"type":"RuntimeDefault"}},
                            "containers":[{"name":"pipkin","image":a.image,"command":["pipkin"],"args":["--web","/workspace"],
                              "env":[{"name":n,"value":v} for n,v in {
                                  "HOME":"/tmp","LISTEN_URL":"http://127.0.0.1:8787","PIPKIN_WEB_CONTAINER":"1",
                                  "PIPKIN_RETENTION":"standard","PIPKIN_CONFIG":"/workspace/.pipkin/config.json",
                                  "PIPKIN_OUTPUT_DIR":"/workspace/.pipkin/outputs","PIPKIN_PROVIDER":"vllm",
                                  "PIPKIN_BASE_URL":"http://127.0.0.1:8000/v1","PIPKIN_MODEL":"fixture"}.items()],
                              "securityContext":{"allowPrivilegeEscalation":False,"capabilities":{"drop":["ALL"]}},
                              "resources":{"limits":{"memory":"512Mi","cpu":"1"},"requests":{"memory":"64Mi","cpu":"50m"}},
                              "readinessProbe":{"tcpSocket":{"port":8787},"periodSeconds":3},
                              "volumeMounts":[{"name":"workspace","mountPath":"/workspace"}]}],
                            "volumes":[{"name":"workspace","persistentVolumeClaim":{"claimName":"workspace"}}]}}}})
        def ready():
            k("rollout","status","deployment/pipkin-e2e","--timeout=120s",timeout=135)
        def pods():
            return json.loads(k("get","pods","-l","app=pipkin-e2e","-o","json"))["items"]
        ready()
        old={x["metadata"]["uid"] for x in pods()}
        pvc=json.loads(k("get","pvc","workspace","-o","json"))
        check(pvc["status"]["phase"]=="Bound","workspace PVC not Bound")
        claim=pvc["metadata"]["uid"]
        with tempfile.TemporaryDirectory(prefix="tb-kube-e2e-") as d:
            root=Path(d)
            p=port()
            c=Client(f"http://127.0.0.1:{p}")
            args=["--context",a.context,"-n",ns,"port-forward","--address","127.0.0.1","deployment/pipkin-e2e",f"{p}:8787"]
            # Port-forward is created solely for this uniquely named fixture.
            with process("kubectl",args,root,os.environ.copy(),c,"/"):
                csrf=token(c.page("/"))
                boundary="fixture-"+secrets.token_hex(8)
                body=(f'--{boundary}\r\nContent-Disposition: form-data; name="csrf"\r\n\r\n{csrf}\r\n'
                      f'--{boundary}\r\nContent-Disposition: form-data; name="files"; filename="restart.txt"\r\n\r\nretained\r\n'
                      f'--{boundary}--\r\n').encode()
                c.request("/workspace/import",data=body,headers={"Content-Type":"multipart/form-data; boundary="+boundary},status=303)
                m=re.search(r'project-[0-9]+/files/restart.txt',c.page("/"))
                check(m is not None,"uploaded fixture not visible")
                project=m[0].split("/")[0]
            k("rollout","restart","deployment/pipkin-e2e")
            ready()
            check(not old.intersection(x["metadata"]["uid"] for x in pods() if not x["metadata"].get("deletionTimestamp")),"pod was not replaced")
            check(json.loads(k("get","pvc","workspace","-o","json"))["metadata"]["uid"]==claim,"PVC was replaced")
            with process("kubectl",args,root,os.environ.copy(),c,"/"):
                import zipfile,io
                data,_=c.form("/workspace/project",{"project":project,"action":"download"},csrf=token(c.page("/")),status=200)
                with zipfile.ZipFile(io.BytesIO(data)) as archive:
                    check(archive.read("restart.txt")==b"retained","PVC contents did not survive pod restart")
        print("PASS: Kubernetes storage binding, real pod replacement, same PVC, uploaded data retained")
    finally:
        if uid:
            current=json.loads(k("get","namespace",ns,"-o","json",namespace=False))
            if current["metadata"]["uid"]==uid and current["metadata"].get("labels",{}).get("tunnelbun.io/e2e")==owner:
                # Kubernetes DELETE preconditions ensure name reuse cannot delete an unrelated namespace.
                body=json.dumps({"apiVersion":"v1","kind":"DeleteOptions","preconditions":{"uid":uid}})
                k("delete","--raw","/api/v1/namespaces/"+ns,"-f","-",data=body,namespace=False)
                k("wait","--for=delete","namespace/"+ns,"--timeout=90s",namespace=False,timeout=100)
                print("PASS: removed owned test namespace",ns)
            else:
                raise RuntimeError("namespace identity changed; refused cleanup: "+ns)


if __name__=="__main__":main()
