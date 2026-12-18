#!/usr/bin/env python3
"""Destructive reset of standard Tunnelbun Linux installations. No shared firewall flush."""
import argparse
import json
import os
from pathlib import Path
import pwd
import grp
import re
import shutil
import signal
import subprocess
import sys
import time

UNITS = ('tunnelbun-cluster-report.timer', 'tunnelbun-cluster-report.service', 'tunnelbun-turn.service', 'tunnelbun-dns-refresh.timer', 'tunnelbun-dns-refresh.service',
         'tunnelbun-dns.service', 'tunnelbunctl.service', 'tunnelbun.service')
PROGRAMS = {'tunnelbun', 'tunnelbunctl'}
FILES = ('/usr/local/bin/tunnelbun', '/usr/local/bin/tunnelbunctl',
         '/usr/local/sbin/tunnelbun-dns-refresh',
         '/etc/sysctl.d/90-tunnelbun-forward.conf', '/etc/sysctl.d/91-tunnelbun-lan-ra.conf')
DIRS = ('/etc/tunnelbun', '/var/lib/tunnelbun', '/var/lib/tunnelbun-agent',
        '/usr/local/share/tunnelbun')
AGENT_VPN_STATE = Path('/var/lib/tunnelbun-agent-vpn')


def guard_agent_namespaces(root=AGENT_VPN_STATE):
    # Refuse to remove the CLI while an isolated workload may still be running.
    if not root.exists():
        return
    if root.is_symlink() or not root.is_dir():
        raise RuntimeError(
            'Unexpected agent VPN state path; inspect manually before reset')
    names = sorted(p.name.removeprefix('bunagent-')
                   for p in root.iterdir() if p.name not in ('.lock','.operations.lock'))
    if names:
        raise RuntimeError('Agent VPN profiles still exist: '+', '.join(names) +
                           '. Stop workloads and use sudo tunnelbunctl agent-vpn remove NAME (interactive) or destroy NAME (managed) before uninstalling.')


TABLE = re.compile(r'tunnelbun_[0-9a-f]{16}\Z')


def mesh_table(family, name):
    return (family == 'inet' and (TABLE.fullmatch(name) is not None or name in ('tunnelbun_forward', 'tunnelbun_turn'))) or (family == 'ip' and name == 'tunnelbun_nat')


def mesh_link(link):
    return (link.get('linkinfo', {}).get('info_kind') == 'wireguard'
            and link.get('ifalias', '').startswith('tunnelbun:')
            and len(link['ifalias']) > len('tunnelbun:'))


def run(*args, check=True):
    result = subprocess.run(
        args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and result.returncode:
        raise RuntimeError(
            f'{" ".join(args)}: {result.stderr.strip() or result.stdout.strip()}')
    return result


def owned_processes():
    found = []
    for p in Path('/proc').iterdir():
        if not p.name.isdecimal():
            continue
        try:
            exe = os.readlink(p / 'exe').removesuffix(' (deleted)')
            if Path(exe).name in PROGRAMS:
                found.append(int(p.name))
        except (OSError, ValueError):
            continue
    return found


def stop_manual():
    # SIGTERM allows the Go agent to remove its interface and the controller to stop mDNS.
    for pid in owned_processes():
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    for _ in range(100):
        if not owned_processes():
            return
        time.sleep(.1)
    raise RuntimeError('Tunnelbun processes still running: ' + ', '.join(map(str,
                       owned_processes())) + '. Stop their supervisor and retry; state not removed.')


def remove_path(path):
    path = Path(path)
    if path.is_symlink() or path.is_file():
        print('Remove', path, flush=True)
        path.unlink()
    elif path.is_dir():
        print('Remove', path, flush=True)
        # Do not descend into a separately mounted filesystem.
        if os.path.ismount(path):
            raise RuntimeError(
                f'{path} is a mount point; unmount it or clean it manually')
        run('rm', '-rf', '--one-file-system', '--', str(path))
        if path.exists():
            raise RuntimeError(
                f'{path} was not fully removed (possible nested mount)')


def cluster_units():
    pattern = re.compile(
        r"tunnelbun-k3d-[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?\.service\Z")
    return tuple(sorted({p.name for base in (Path("/etc/systemd/system"), Path("/run/systemd/system")) for p in base.glob("tunnelbun-k3d-*.service") if pattern.fullmatch(p.name)}))


def unit_paths(units=None):
    units = units if units is not None else cluster_units() + UNITS
    for base in (Path('/etc/systemd/system'), Path('/run/systemd/system')):
        for unit in units:
            yield base / unit
            yield base / (unit + '.d')
            for directory in base.glob('*.wants'):
                yield directory / unit
            for directory in base.glob('*.requires'):
                yield directory / unit


def ca_digest(path):
    # Match only individual public PEM certificates; never delete a certificate bundle.
    try:
        content = path.read_bytes()
    except OSError:
        return None
    if len(content) > 65536 or content.count(b'-----BEGIN CERTIFICATE-----') != 1 or b'PRIVATE KEY-----' in content:
        return None
    result = run('openssl', 'x509', '-in', str(path), '-noout',
                 '-fingerprint', '-sha256', check=False)
    return result.stdout.strip() if result.returncode == 0 else None


def clean_trust(repo):
    if not shutil.which('openssl'):
        print(
            'WARNING: openssl absent; remove any previously trusted Tunnelbun CA manually.')
        return
    roots = [repo / 'data/tls/ca.crt', Path('/var/lib/tunnelbun/tls/ca.crt')]
    digests = {d for p in roots if (d := ca_digest(p))}
    if not digests:
        return
    trust = Path('/usr/local/share/ca-certificates')
    changed = False
    for p in trust.rglob('*.crt'):
        if not p.is_symlink() and p.is_file() and ca_digest(p) in digests:
            remove_path(p)
            changed = True
    if changed:
        run('update-ca-certificates', '--fresh')
    # Only remove the known downloaded copy if it matches a CA being destroyed.
    if os.environ.get('SUDO_UID', '').isdigit():
        user = pwd.getpwuid(int(os.environ['SUDO_UID']))
        p = Path(user.pw_dir) / 'tunnelbun-ca.crt'
        if not p.is_symlink() and ca_digest(p) in digests:
            remove_path(p)


def clean_account():
    try:
        turn = pwd.getpwnam("tunnelbun-turn")
    except KeyError:
        turn = None
    if turn and turn.pw_uid < 1000 and Path(turn.pw_shell).name in ("nologin", "false"):
        run("userdel", "tunnelbun-turn")
        try:
            tg = grp.getgrnam("tunnelbun-turn")
        except KeyError:
            tg = None
        if tg and not tg.gr_mem and not any(u.pw_gid == tg.gr_gid for u in pwd.getpwall()):
            run("groupdel", "tunnelbun-turn")

    try:
        user = pwd.getpwnam('tunnelbun')
    except KeyError:
        user = None
    if user:
        if user.pw_uid >= 1000 or Path(user.pw_shell).name not in ('nologin', 'false'):
            print(
                'WARNING: tunnelbun account does not look like the documented service account; left intact.')
            return
        # never -r: home and mail are not project-managed
        run('userdel', 'tunnelbun')
    try:
        group = grp.getgrnam('tunnelbun')
    except KeyError:
        return
    if not group.gr_mem and not any(u.pw_gid == group.gr_gid for u in pwd.getpwall()):
        run('groupdel', 'tunnelbun')
    else:
        print('WARNING: tunnelbun group still has members; left intact.')


def reset(repo):
    if not Path('/run/systemd/system').is_dir():
        raise RuntimeError(
            'Run on the Linux systemd host, not inside a container without host systemd.')
    guard_agent_namespaces()
    # Stop timer before resolver/agent; preserve binaries and credentials for ExecStopPost.
    units = cluster_units() + UNITS
    for unit in units:
        status = run('systemctl', 'show', unit, '-p',
                     'LoadState', '--value', check=False)
        if status.stdout.strip() == 'not-found':
            continue
        if status.returncode:
            raise RuntimeError(
                f'Cannot inspect {unit}: {status.stderr.strip()}')
        print('Stop', unit, flush=True)
        run('systemctl', 'stop', unit)
        result = run('systemctl', 'disable', unit, check=False)
        if result.returncode:
            print(
                f'WARNING: disable {unit}: {result.stderr.strip()} (removing standard unit links below)')
        run('systemctl', 'reset-failed', unit, check=False)
    stop_manual()
    if not shutil.which('ip'):
        raise RuntimeError('iproute2 is required to verify tunnel cleanup')
    for link in json.loads(run('ip', '-j', '-d', 'link', 'show').stdout):
        if mesh_link(link):
            print('Delete owned WireGuard interface',
                  link['ifname'], flush=True)
            run('ip', 'link', 'delete', 'dev', link['ifname'])
    if shutil.which('nft'):
        for entry in json.loads(run('nft', '-j', 'list', 'tables').stdout)['nftables']:
            table = entry.get('table', {})
            family, name = table.get('family', ''), table.get('name', '')
            if mesh_table(family, name):
                print('Delete owned firewall table', family, name, flush=True)
                run('nft', 'delete', 'table', family, name)
    elif Path('/proc/modules').exists() and 'nf_tables ' in Path('/proc/modules').read_text():
        raise RuntimeError(
            'nftables is loaded but nft is missing; install nftables to verify cleanup')
    else:
        print('WARNING: nft command unavailable; cannot inspect nftables. Verify no old Tunnelbun tables remain.')
    if owned_processes():
        raise RuntimeError(
            'Tunnelbun restarted during reset; disable its external supervisor and retry.')
    clean_trust(repo)
    for p in unit_paths(units):
        remove_path(p)
    run('systemctl', 'daemon-reload')
    for p in (*FILES, *DIRS, repo / 'data', repo / 'bin', repo / '.env'):
        remove_path(p)
    clean_account()
    print('Reset complete. Source and Git history retained. Shared packages, Docker/k3d clusters, and live global sysctls retained.')
    print('Forget old WireGuard profiles and remove old CA trust from phones/browsers before re-enrolling.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--yes', action='store_true',
                        help='confirm irreversible development reset')
    args = parser.parse_args()
    repo = Path(__file__).resolve().parent.parent
    if os.geteuid() != 0:
        parser.error('run via make uninstall (sudo required)')
    print('DESTRUCTIVE: remove all standard Tunnelbun host installations and this checkout\'s data/, bin/, .env.')
    print('Repository:', repo)
    print('All users, signing keys, TLS CA, invitations and device credentials will be lost.')
    if not args.yes and input('Type RESET to continue: ') != 'RESET':
        print('Cancelled; nothing removed.')
        return
    try:
        reset(repo)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f'Reset stopped: {exc}', file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
