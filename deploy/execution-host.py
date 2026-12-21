#!/usr/bin/python3
"""Opt-in management of locally provisioned workloads. No remote command execution."""
import json
import fcntl
import os
import re
import ssl
import stat
import subprocess
import sys
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path

CONFIG = Path('/etc/tunnelbun/execution-host.json')
BASE = Path('/var/lib/tunnelbun-agent-vpn')
NAME = re.compile(r'[a-z][a-z0-9-]{0,31}\Z')
ID = re.compile(r'[A-Za-z0-9_-]{43}\Z')
SYSTEMCTL = '/usr/bin/systemctl'


def private_bytes(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
            raise ValueError('Configuration must be a root-owned private regular file')
        raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError('Configuration too large')
    return raw


def private_json(path):
    return json.loads(private_bytes(path))


def validate_config(c):
    if set(c) != {'url', 'id', 'token', 'ca', 'workloads'}:
        raise ValueError('Unexpected host configuration fields')
    u = urllib.parse.urlsplit(c['url'])
    if u.scheme != 'https' or not u.hostname or u.username or u.password or u.path not in ('', '/') or u.query or u.fragment:
        raise ValueError('Use the controller HTTPS origin')
    if not ID.fullmatch(c['id']) or not ID.fullmatch(c['token']):
        raise ValueError('Invalid host credentials')
    if not Path(c['ca']).is_absolute():
        raise ValueError('CA path must be absolute')
    names = c['workloads']
    if not isinstance(names, list) or len(names) > 64 or any(not isinstance(n, str) or not NAME.fullmatch(n) for n in names) or len(set(names)) != len(names):
        raise ValueError('Invalid workload allowlist')
    return c


def unit(name):
    if not NAME.fullmatch(name):
        raise ValueError('Invalid workload name')
    return 'tunnelbun-agent-work-' + name + '.service'


def inspect(name):
    directory = BASE / ('bunagent-' + name)
    st = directory.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
        raise ValueError('Unsafe workload directory')
    if (directory / 'retiring').exists():
        raise ValueError('Workload is being retired')
    policy = private_json(directory / 'policy.json')
    generation = private_bytes(directory / 'generation').decode().strip()
    if not re.fullmatch(r'[a-f0-9]{32}', generation):
        raise ValueError('Invalid deployment identity')
    p = subprocess.run([SYSTEMCTL, 'show', unit(name), '--property=ActiveState,LoadState,UnitFileState', '--no-pager'], capture_output=True, text=True, check=True, timeout=10)
    fields = dict(line.split('=', 1) for line in p.stdout.splitlines() if '=' in line)
    if fields.get('LoadState') != 'loaded':
        raise ValueError('Workload service not loaded')
    state = fields.get('ActiveState', 'unknown')
    if state not in ('active', 'inactive', 'failed', 'activating', 'deactivating'):
        state = 'unknown'
    boot = fields.get('UnitFileState', 'unknown')
    if boot not in ('enabled', 'disabled', 'static', 'masked'):
        boot = 'unknown'
    resources = policy.get('resources', {})
    result={'name': name, 'generation': generation, 'state': state,
            'gpu': policy.get('gpu') or '', 'runtime': policy.get('runtime', 'custom'),
            'retention': policy.get('retention', 'standard'),
            'cpu_percent': resources.get('--cpu-percent', 0),
            'memory_mib': resources.get('--memory-mib', 4096),
            'tasks_max': resources.get('--tasks-max', 512), 'boot_state': boot}
    if result['retention']=='zdr':
        result['zdr_controls']='unverified'
        if state=='active':
            try:
                evidence=subprocess.run(['/usr/local/bin/tunnelbunctl','agent-vpn','_zdr-status',name],capture_output=True,text=True,check=True,timeout=12)
                if json.loads(evidence.stdout)=={'status':'verified','scope':'host-controls','remote_retention_verified':False}:
                    result['zdr_controls']='verified'
            except (OSError,ValueError,subprocess.SubprocessError): pass
    return result


def gpu_metrics():
    # Physical device metrics are shared by every workload using that GPU.
    # Do not query application names, processes or other user data.
    try:
        p = subprocess.run(['/usr/bin/nvidia-smi', '--query-gpu=uuid,memory.used,memory.total,utilization.gpu', '--format=csv,noheader,nounits'],
                           capture_output=True, text=True, check=True, timeout=5)
        result = {}
        seen = set()
        for line in p.stdout.splitlines():
            uuid, used, total, util = (part.strip() for part in line.split(','))
            if not re.fullmatch(r'GPU-[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}',uuid):
                raise ValueError('Invalid GPU identity')
            uuid='GPU-'+uuid[4:].lower()
            if uuid in seen: raise ValueError('Duplicate GPU telemetry')
            seen.add(uuid)
            # An unsupported metric on one GPU must not erase other readings.
            try: used, total, util = int(used), int(total), int(util)
            except ValueError: continue
            if 0 <= used <= total <= 1048576 and total > 0 and 0 <= util <= 100:
                result[uuid] = {'available': True, 'used_mib': used, 'total_mib': total, 'utilization': util}
        return result
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def poll(c, reports):
    context = ssl.create_default_context(cafile=c['ca'])
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=context))
    request = urllib.request.Request(c['url'].rstrip('/') + '/api/v1/execution-hosts/' + c['id'] + '/poll', data=json.dumps({'workloads': reports, 'complete': len(reports) == len(c['workloads'])}).encode(), headers={'Authorization': 'Bearer ' + c['token'], 'Content-Type': 'application/json'}, method='POST')
    with opener.open(request, timeout=15) as response:
        raw = response.read(65537)
    if len(raw) > 65536:
        raise ValueError('Oversized controller response')
    return json.loads(raw)['workloads'] or []


def reconcile(reports, desired, recheck=None):
    observed = {r['name']: r for r in reports}
    actions = []
    seen = set()
    for w in desired:
        name, target = w['name'], w['desired']
        if name not in observed or name in seen or w['generation'] != observed[name]['generation'] or target not in ('', 'running', 'stopped'):
            raise ValueError('Invalid desired workload response')
        seen.add(name)
        state = observed[name]['state']
        if target == 'running' and state == 'inactive':
            actions.append(('start', name, w['generation']))
        elif target == 'stopped' and (state in ('active', 'activating', 'failed') or observed[name].get('boot_state') == 'enabled'):
            actions.append(('disable', name, w['generation']))
    # Validate entire response before doing anything.
    for action, name, generation in actions:
        if recheck is not None and not recheck(name, generation):
            continue
        argv = [SYSTEMCTL, '--no-block', action]
        if action == 'disable': argv.append('--now')
        subprocess.run([*argv, unit(name)], check=True, timeout=10)


def stop_revoked(names):
    fd = os.open(BASE / '.lock', os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        failed = False
        for name in names:
            try:
                subprocess.run([SYSTEMCTL, '--no-block', 'disable', '--now', unit(name)], check=True, timeout=10)
            except (OSError, ValueError, subprocess.SubprocessError):
                failed = True
        if failed:
            raise ValueError('Unable to disable all approved workloads; retry and inspect systemd')


def main():
    if os.geteuid() != 0:
        raise ValueError('Execution host service requires root')
    c = validate_config(private_json(CONFIG))
    reports = []
    for name in c['workloads']:
        try:
            reports.append(inspect(name))
        except (ValueError, OSError, subprocess.SubprocessError):
            print('Unable to inspect approved workload: ' + name, file=sys.stderr)
    if any(r['gpu'] for r in reports):
        metrics = gpu_metrics()
        for report in reports:
            uuid=report['gpu']
            canonical='GPU-'+uuid[4:].lower() if uuid else ''
            if canonical in metrics:
                report['gpu_stats'] = metrics[canonical]
    try:
        desired = poll(c, reports)
    except urllib.error.HTTPError as exc:
        if exc.code not in (401, 403):
            raise
        # A verified controller denial revokes management authority. Disable
        # boot activation and queue stop for every locally approved unit.
        # Ordinary network outages/5xx are not interpreted as revocation.
        stop_revoked(c['workloads'])
        print('Execution host credential rejected; approved workloads disabled and stop requested.', file=sys.stderr)
        return
    if not reports:
        return
    # Serialize against local namespace deployment/removal while submitting fixed jobs.
    # Never hold this lock during network I/O or while waiting for systemd jobs.
    fd = os.open(BASE / '.lock', os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        def unchanged(name, generation):
            try:
                return inspect(name)['generation'] == generation
            except (ValueError, OSError, subprocess.SubprocessError):
                return False
        reconcile(reports, desired, recheck=unchanged)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        # Avoid printing controller response, credentials, or exception URLs.
        print('Execution host sync failed; no new desired state accepted. Check configuration and connectivity.', file=sys.stderr)
        sys.exit(1)
