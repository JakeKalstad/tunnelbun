"""Conservative local cluster absence checks shared by setup and uninstall."""
import json
import os
from pathlib import Path
import stat


def absent(profile, home, run, mini_home=None):
    """Only positive inventory results establish absence; errors propagate."""
    home = Path(home)
    base = Path(mini_home or home)
    for root in {home/'.minikube', base, base/'.minikube'}:
        for folder in ('profiles', 'machines'):
            p = root/folder/profile
            if p.exists() or p.is_symlink():
                return False
    names = run('docker', 'ps', '-a', '--format', '{{.Names}}')
    if names.returncode:
        raise RuntimeError('Cannot verify local Docker inventory')
    if profile in names.stdout.splitlines():
        return False
    listing = run('minikube', 'profile', 'list', '-o', 'json')
    if listing.returncode:
        if any(x in (listing.stdout+' '+listing.stderr).lower() for x in ('mk_usage_no_profile', 'no minikube profile was found', 'no profiles found')):
            return True
        raise RuntimeError('Cannot verify Minikube inventory')
    try:
        data = json.loads(listing.stdout)
        if not isinstance(data, dict) or not any(k in data for k in ('valid','invalid','Valid','Invalid')):
            raise ValueError()
        return not any(item.get('Name', item.get('name')) == profile for k in ('valid','invalid','Valid','Invalid') for item in (data.get(k) or []))
    except (ValueError, TypeError, AttributeError) as exc:
        raise RuntimeError('Invalid Minikube inventory') from exc


def private_artifacts(config, uid):
    for p in (config, config.with_suffix('.owned')):
        try:
            s = p.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(s.st_mode) or s.st_uid != uid or s.st_mode & 0o077:
            raise RuntimeError('Unsafe dedicated artifact: '+str(p))
