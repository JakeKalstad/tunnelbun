#!/usr/bin/env python3
"""Explicit local deletion; never invoked by the controller."""
import argparse
import fcntl
import importlib.util
import os
import time
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


def remove(args, run=subprocess.check_output, confirm=input, verify_binding=None, wait=False):
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', args.namespace) or args.namespace in ('default', 'kube-system', 'kube-public', 'kube-node-lease'):
        raise ValueError('Unsafe namespace')
    if not re.fullmatch(r'[A-Za-z0-9_-]{43}', args.connector):
        raise ValueError('Invalid connector identity')
    cfg = run([sys.executable, str(Path(__file__).with_name('ai-kubeconfig.py')), args.connector, args.context, args.endpoint], text=True).strip()
    def k(*cmd, body=None):
        return run(['kubectl', '--kubeconfig', cfg, '--context', args.context, '--request-timeout=30s', *cmd], text=True, input=body, timeout=40)
    def get(*cmd):
        return json.loads(k('get', *cmd, '-o', 'json'))
    def optional(*cmd):
        raw = k('get', *cmd, '--ignore-not-found', '-o', 'json')
        if not raw.strip():
            return None
        obj = json.loads(raw)
        return None if obj.get('kind') == 'List' and not obj.get('items') else obj
    def await_removed(obj, *cmd):
        if not wait:
            return
        deadline = time.monotonic() + 90
        while True:
            current = optional(*cmd)
            if current is None:
                print('Confirmed removed:', ' '.join(cmd))
                return
            if current['metadata']['uid'] != obj['metadata']['uid']:
                raise ValueError('A replacement resource appeared; no further deletion attempted')
            if time.monotonic() >= deadline:
                raise ValueError('Deletion still pending. Retry to inspect progress; do not remove finalizers or stop tracking yet.')
            time.sleep(2)
    def delete(path, obj):
        m = obj['metadata']
        k('delete', '--raw', path, '-f', '-', body=json.dumps({'apiVersion':'v1','kind':'DeleteOptions','preconditions':{'uid':m['uid'],'resourceVersion':m['resourceVersion']},'propagationPolicy':'Foreground'}))
    ns = args.namespace
    if args.kind == 'workspace':
        if not ns.startswith('ai-'):
            raise ValueError('Not a dedicated AI namespace')
        obj = optional('namespace', ns)
        if obj is None:
            print('Workspace namespace already absent. You may stop tracking it.')
            return
        labels = obj['metadata'].get('labels', {})
        if labels.get('tunnelbun.io/ai-managed') != 'true' or labels.get('tunnelbun.io/ai-retention') not in ('standard','zdr'):
            raise ValueError('Namespace is not marked as guided AI')
        if verify_binding and not obj['metadata'].get('deletionTimestamp'):
            verify_binding(args, get('rolebinding', 'tunnelbun-ai-status', '-n', ns))
        if obj['metadata'].get('deletionTimestamp'):
            print('Workspace deletion already pending; checking progress.')
            await_removed(obj, 'namespace', ns)
            return
        print('This deletes ALL resources in', ns, 'including model PVCs and workspace data. Stop the original launcher first.')
        if confirm('Type DELETE-'+ns+': ') != 'DELETE-'+ns:
            raise ValueError('Cancelled')
        # A UID/resourceVersion test prevents deleting a replacement namespace.
        delete('/api/v1/namespaces/'+ns, obj)
        print('Namespace deletion requested.')
        await_removed(obj, 'namespace', ns)
        print('Stop tracking only after namespace removal is confirmed.')
    else:
        if not re.fullmatch(r'[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?', args.name) or not ns.startswith('tb-') or ns.endswith('-control'):
            raise ValueError('Invalid managed application scope')
        name = 'tb-'+args.name
        expected = {'app.kubernetes.io/managed-by':'tunnelbun','tunnelbun.io/connector':hashlib.sha256(args.connector.encode()).hexdigest()[:32],'tunnelbun.io/application':args.name}
        def owned(obj):
            m = obj['metadata']
            return m['namespace']==ns and m['name']==name and all(m.get('labels',{}).get(k)==v for k,v in expected.items())
        d = optional('deployment', name, '-n', ns)
        if d is None:
            if optional('service', name, '-n', ns) is not None:
                raise ValueError('Deployment absent but service remains; inspect ownership locally before removal')
            print('Deployment and service already absent; PVCs and Secrets retained.')
            return
        if not owned(d) or d['metadata']['uid'] != args.uid:
            raise ValueError('Deployment ownership or identity changed')
        svc = optional('service', name, '-n', ns)
        if svc and not owned(svc):
            raise ValueError('Service ownership changed')
        if confirm('Type DELETE-'+args.name+' (PVCs and Secrets retained): ') != 'DELETE-'+args.name:
            raise ValueError('Cancelled')
        if svc and not svc['metadata'].get('deletionTimestamp'):
            delete('/api/v1/namespaces/'+ns+'/services/'+name, svc)
        if svc:
            await_removed(svc, 'service', name, '-n', ns)
        if not d['metadata'].get('deletionTimestamp'):
            delete('/apis/apps/v1/namespaces/'+ns+'/deployments/'+name, d)
        await_removed(d, 'deployment', name, '-n', ns)
        print('Removal requested; PVCs and Secrets retained.')


def verify_workspace_binding(args, binding):
    spec = importlib.util.spec_from_file_location('cluster_apps', Path(__file__).with_name('cluster-apps.py'))
    apps = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(apps)
    try:
        c = apps.read_config(apps.resolve_config(connector_id=args.connector, context=args.context))
    except (apps.SetupError, OSError, ValueError) as exc:
        raise ValueError('Cannot verify local connector ownership') from exc
    expected = {'kind':'ServiceAccount', 'name':'connector', 'namespace':c['namespace']+'-control'}
    ref = binding.get('roleRef', {})
    if ref.get('kind') != 'Role' or ref.get('name') != 'tunnelbun-ai-status' or not any(all(subject.get(k)==v for k,v in expected.items()) for subject in binding.get('subjects', [])):
        raise ValueError('Workspace is not bound to this connector; refusing deletion')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for field in ('kind','connector','context','endpoint','namespace'):
        p.add_argument(field)
    p.add_argument('--name',default='')
    p.add_argument('--uid',default='')
    a=p.parse_args()
    if a.kind not in ('workspace','application'):
        p.error('Unknown resource kind')
    try:
        if a.kind == 'workspace':
            lock = subprocess.check_output([sys.executable, str(Path(__file__).with_name('ai-checkpoint.py')), 'lock-path', a.context, a.namespace, a.endpoint], text=True, timeout=40).strip()
            with os.fdopen(os.open(lock, os.O_RDWR | os.O_NOFOLLOW), 'r+') as handle:
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise ValueError('Workspace launcher is active. Stop it before deleting; retry this command.') from None
                remove(a, verify_binding=verify_workspace_binding, wait=True)
        else:
            remove(a, wait=True)
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        print('Removal stopped:', e, file=sys.stderr)
        return 1
    return 0

if __name__=='__main__':
    sys.exit(main())
