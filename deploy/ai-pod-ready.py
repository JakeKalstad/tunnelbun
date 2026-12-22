#!/usr/bin/env python3
"""Local readiness gate: report only fixed failure categories, never logs."""
import json
import subprocess
import sys
import time


def state(pod):
    status = pod.get('status', {})
    if pod.get('metadata', {}).get('deletionTimestamp'):
        return 'deleted'
    for container in status.get('initContainerStatuses', []) + status.get('containerStatuses', []):
        current = container.get('state', {})
        if 'terminated' in current and current['terminated'].get('exitCode') != 0:
            return 'container-exited'
        if current.get('waiting', {}).get('reason') in ('CrashLoopBackOff', 'ImagePullBackOff', 'ErrImagePull', 'CreateContainerConfigError', 'CreateContainerError'):
            return 'container-startup-failed'
    if status.get('phase') in ('Failed', 'Succeeded'):
        return 'pod-ended'
    if any(c.get('type') == 'Ready' and c.get('status') == 'True' for c in status.get('conditions', [])):
        return 'ready'
    return 'waiting'


def main():
    ctx, ns, pod, seconds = sys.argv[1:]
    deadline = time.monotonic() + int(seconds)
    while time.monotonic() < deadline:
        try:
            raw = subprocess.check_output(['kubectl', '--context', ctx, '-n', ns, 'get', 'pod', pod, '-o', 'json', '--request-timeout=10s'], stderr=subprocess.DEVNULL, timeout=15)
            result = state(json.loads(raw))
        except (subprocess.SubprocessError, ValueError, OSError):
            result = 'status-unavailable'
        if result == 'ready':
            return 0
        if result != 'waiting':
            print('Inference readiness failed: ' + result, file=sys.stderr)
            return 1
        time.sleep(3)
    print('Inference readiness timed out', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
