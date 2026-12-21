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
import stat
import subprocess
import sys
import time

UNITS = ('tunnelbun-backup.timer', 'tunnelbun-backup.service', 'tunnelbun-execution-host.timer', 'tunnelbun-execution-host.service', 'tunnelbun-cluster-report.timer', 'tunnelbun-cluster-report.service', 'tunnelbun-turn.service', 'tunnelbun-mdns-overlay.service', 'tunnelbun-dns-refresh.timer', 'tunnelbun-dns-refresh.service',
         'tunnelbun-dns.service', 'tunnelbunctl.service', 'tunnelbun.service')
PROGRAMS = {'tunnelbun', 'tunnelbunctl'}
FILES = ('/usr/local/bin/tunnelbun', '/usr/local/bin/tunnelbunctl',
         '/usr/local/sbin/tunnelbun-dns-refresh',
         '/etc/sysctl.d/90-tunnelbun-forward.conf', '/etc/sysctl.d/91-tunnelbun-lan-ra.conf')
DIRS = ('/etc/tunnelbun', '/var/lib/tunnelbun', '/var/lib/tunnelbun-agent',
        '/usr/local/share/tunnelbun', '/usr/local/lib/tunnelbun')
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


TABLE = re.compile(r'tunnelbun_(?:lease_)?[0-9a-f]{16}\Z')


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



def gpu_owner(config, uid):
    """A private ownership receipt, not just a recoverable kubeconfig name."""
    path = config.with_suffix('.owned')
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'r') as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
                return None
            value = source.read(66).strip()
    except (OSError, UnicodeError):
        return None
    return value if re.fullmatch(r'[0-9a-f]{64}', value) else None


def clean_local_clusters(repo):
    # Run cluster tools as the original management user, never as root.
    uid = os.environ.get('SUDO_UID', '')
    if not uid.isdecimal() or int(uid) == 0:
        print('WARNING: no invoking management user; local connector cleanup skipped.')
        return
    user = pwd.getpwuid(int(uid))
    home = Path(user.pw_dir)
    configdir = home / '.config/tunnelbun'
    if configdir.is_symlink() or configdir.parent.is_symlink() or (home / '.kube').is_symlink():
        raise RuntimeError('Unexpected symlink in management configuration paths; inspect manually.')
    prefix = ('runuser', '-u', user.pw_name, '--', 'env', 'HOME='+str(home))
    # Disable managed user services before stopping processes, otherwise systemd
    # can restart them during reset. Never follow user-controlled directory links.
    units = home / '.config/systemd/user'
    if any(p.is_symlink() for p in (home/'.config', home/'.config/systemd', units, units/'default.target.wants')):
        raise RuntimeError('Unexpected symlink in user service paths; inspect manually.')
    for unit in sorted(units.glob('tunnelbun-connector-*.service')):
        if not re.fullmatch(r'tunnelbun-connector-[A-Za-z0-9_-]{43}\.service', unit.name):
            continue
        if unit.is_symlink() or not unit.is_file() or unit.stat().st_uid != user.pw_uid:
            continue
        if not unit.read_text().startswith('# Managed by Tunnelbun cluster connector\n'):
            continue
        runtime = Path('/run/user') / str(user.pw_uid)
        if (runtime/'bus').exists():
            run(*prefix, 'XDG_RUNTIME_DIR='+str(runtime), 'DBUS_SESSION_BUS_ADDRESS=unix:path='+str(runtime/'bus'),
                'systemctl', '--user', 'disable', '--now', unit.name)
        remove_path(units/'default.target.wants'/unit.name)
        remove_path(unit)
        if (runtime/'bus').exists():
            run(*prefix, 'XDG_RUNTIME_DIR='+str(runtime), 'DBUS_SESSION_BUS_ADDRESS=unix:path='+str(runtime/'bus'),
                'systemctl', '--user', 'daemon-reload')
    # Stop only connector scripts from this checkout or the installed project.
    for p in Path('/proc').iterdir():
        if not p.name.isdecimal():
            continue
        try:
            if p.stat().st_uid != user.pw_uid:
                continue
            args = (p/'cmdline').read_bytes().split(b'\0')
            cwd = Path(os.readlink(p/'cwd'))
            if any(Path(os.fsdecode(a)).name == 'cluster-apps.py' and
                   (cwd / os.fsdecode(a)).resolve() in (repo/'deploy/cluster-apps.py', Path('/usr/local/lib/tunnelbun/cluster-apps.py')) for a in args if a):
                os.kill(int(p.name), signal.SIGTERM)
        except (OSError, ValueError):
            continue
    # A recovered or legacy kubeconfig is not ownership proof.
    for config in sorted((home/'.kube').glob('tunnelbun-*.config')):
        profile = config.name[len('tunnelbun-'):-len('.config')]
        if not re.fullmatch(r'[a-z][a-z0-9-]{0,31}', profile) or config.is_symlink() or config.stat().st_uid != user.pw_uid:
            continue
        owned_id = gpu_owner(config, user.pw_uid)
        if not owned_id:
            print('Preserve GPU profile without a verified Tunnelbun ownership receipt:', profile, flush=True)
            continue
        identity = run(*prefix, 'docker', 'inspect', '--format', '{{.Id}}', profile, check=False)
        if identity.returncode or identity.stdout.strip() != owned_id:
            print('Preserve GPU profile whose original container cannot be verified:', profile, flush=True)
            continue
        # Verify the file has the shape of our dedicated kubeconfig, without logging it.
        # Minikube writes YAML; kubectl normalizes it as the unprivileged owner.
        view = run(*prefix, 'KUBECONFIG='+str(config), 'kubectl', 'config', 'view', '-o', 'json', check=False)
        if view.returncode:
            raise RuntimeError('Cannot verify dedicated kubeconfig; refusing deletion: '+str(config))
        contexts = json.loads(view.stdout).get('contexts') or []
        if len(contexts) != 1 or contexts[0].get('name') != profile:
            raise RuntimeError('Dedicated kubeconfig contains unrelated contexts; refusing deletion: '+str(config))
        print('Delete managed GPU profile', profile, flush=True)
        run(*prefix, 'KUBECONFIG='+str(config), 'minikube', 'delete', '-p', profile)
        # Remove only matching entries from the ordinary kubeconfig, if present.
        ordinary = home/'.kube/config'
        if ordinary.is_file() and not ordinary.is_symlink():
            run(*prefix, 'KUBECONFIG='+str(ordinary), 'kubectl', 'config', 'delete-context', profile, check=False)
        remove_path(config)
        remove_path(config.with_suffix('.owned'))
    remove_path(configdir)



def guard_local_setup(repo, proc=Path('/proc')):
    """Do not reset credentials or cluster state during an approved local job."""
    uid = os.environ.get('SUDO_UID', '')
    if not uid.isdecimal() or int(uid) == 0:
        return
    active_scripts = {'provision-local.py', 'provision-worker.py', 'gpu-setup.py', 'connect-gpu.sh'}
    for process in proc.iterdir():
        if not process.name.isdecimal():
            continue
        try:
            if process.stat().st_uid != int(uid):
                continue
            args = [os.fsdecode(a) for a in (process/'cmdline').read_bytes().split(b'\0') if a]
            cwd = Path(os.readlink(process/'cwd'))
            for arg in args:
                name = Path(arg).name
                setup_command = name in active_scripts or (name == 'cluster-apps.py' and args[-1] in ('setup', 'connect', 'renew'))
                if setup_command and (cwd/arg).resolve() == (repo/'deploy'/name).resolve():
                    raise RuntimeError('Local cluster setup is still active. Finish or close the setup assistant and retry the reset.')
        except (OSError, ValueError):
            continue


def reset(repo):
    if not Path('/run/systemd/system').is_dir():
        raise RuntimeError(
            'Run on the Linux systemd host, not inside a container without host systemd.')
    guard_agent_namespaces()
    guard_local_setup(repo)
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
    clean_local_clusters(repo)
    clean_trust(repo)
    for p in unit_paths(units):
        remove_path(p)
    run('systemctl', 'daemon-reload')
    for p in (*FILES, *DIRS, repo / 'data', repo / 'bin', repo / '.env'):
        remove_path(p)
    clean_account()
    print('Reset complete. Source and Git history retained. Shared packages, unrelated clusters, and live global sysctls retained.')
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
    print('Also removes the invoking user’s Tunnelbun connector configuration and verified Tunnelbun-owned GPU profiles, including their workloads and volumes. Recovered or unverified profiles are preserved.')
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
