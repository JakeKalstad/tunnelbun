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
import tempfile

# Python -I omits the script directory. Load only the bundled helper.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import local_cluster_state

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
    try:
        info = root.lstat()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise RuntimeError('Cannot verify agent VPN state; reset refused') from exc
    if not stat.S_ISDIR(info.st_mode):
        raise RuntimeError(
            'Unexpected agent VPN state path; inspect manually before reset')
    try:
        names = sorted(p.name.removeprefix('bunagent-')
                       for p in root.iterdir() if p.name not in ('.lock','.operations.lock'))
    except OSError as exc:
        raise RuntimeError('Cannot inspect agent VPN profiles; reset refused') from exc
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


def run(*args, check=True, timeout=120):
    result = subprocess.run(
        args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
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


def forward_shape(args):
    """Recognise the exact legacy AI launcher invocation, not arbitrary port users."""
    if len(args) != 10 or Path(args[0]).name != 'kubectl':
        return False
    if args[1] != '--context' or args[3] != '-n' or args[5:8] != ['port-forward', '--address', '127.0.0.1']:
        return False
    if not re.fullmatch(r'ai-[a-z0-9]+', args[4]):
        return False
    if not (args[8] == 'deployment/tunnelbun-pipkin' or re.fullmatch(r'pod/tunnelbun-zdr-session-[a-z0-9]+', args[8])):
        return False
    return args[9] == '8787:8787'


def owned_forward(args, environment, configs):
    return forward_shape(args) and (environment.get('KUBECONFIG'), args[2]) in configs


def stop_local_forwards(home, uid, proc=Path('/proc')):
    configs = set()
    for config in (home/'.kube').glob('tunnelbun-*.config'):
        if not config.is_symlink() and config.is_file() and config.stat().st_uid == uid:
            profile = config.name[len('tunnelbun-'):-len('.config')]
            configs.add((str(config), profile))
    if not configs:
        return
    profiles = {profile for _, profile in configs}
    # pidfds prevent a recycled PID from receiving the termination signal.
    for p in proc.iterdir():
        if not p.name.isdecimal():
            continue
        fd = None
        try:
            if p.stat().st_uid != uid:
                continue
            fd = os.pidfd_open(int(p.name))
            args = [os.fsdecode(a) for a in (p/'cmdline').read_bytes().split(b'\0') if a]
            # Most same-UID processes are unrelated. Do not read their private
            # environments (which may be protected even from this caller).
            if not forward_shape(args) or args[2] not in profiles:
                continue
            try:
                env = dict(os.fsdecode(a).split('=', 1) for a in (p/'environ').read_bytes().split(b'\0') if b'=' in a)
            except PermissionError as exc:
                # A plausible owned forward is not safe to delete blindly,
                # nor can we claim a full reset while it may still be running.
                raise RuntimeError('Cannot verify ownership of a possible Tunnelbun AI port-forward; stop it locally and retry uninstall') from exc
            if not owned_forward(args, env, configs):
                continue
            print('Stop Tunnelbun AI port-forward', p.name, flush=True)
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            import select
            poll = select.poll()
            poll.register(fd, select.POLLIN)
            if not poll.poll(5000):
                signal.pidfd_send_signal(fd, signal.SIGKILL)
                if not poll.poll(5000):
                    raise RuntimeError('AI port-forward did not terminate; retry uninstall')
        except (FileNotFoundError, ProcessLookupError):
            continue
        finally:
            if fd is not None:
                os.close(fd)


def clean_local_clusters(repo, explicit_profile=None, clusters_only=False, proc=Path('/proc')):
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
    if not clusters_only:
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
        for p in proc.iterdir():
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
    stop_local_forwards(home, user.pw_uid, proc)
    # Use a disposable kubeconfig: deletion must not depend on a working API
    # or parse the user's damaged/shared kubeconfig.
    configs = set((home/'.kube').glob('tunnelbun-*.config'))
    configs.update(p.with_suffix('.config') for p in (home/'.kube').glob('tunnelbun-*.owned'))
    if explicit_profile:
        configs = {home/'.kube'/('tunnelbun-'+explicit_profile+'.config')}
    failures = []
    for config in sorted(configs):
        profile = config.name[len('tunnelbun-'):-len('.config')]
        if not re.fullmatch(r'[a-z][a-z0-9-]{0,31}', profile) or config.is_symlink() or (config.exists() and config.stat().st_uid != user.pw_uid):
            failures.append('Unsafe dedicated configuration: '+str(config))
            continue
        try:
            local_cluster_state.private_artifacts(config, user.pw_uid)
            local = (*prefix, 'DOCKER_HOST=unix:///var/run/docker.sock', 'DOCKER_CONTEXT=')
            def inventory(*args):
                return run(*local, *args, check=False, timeout=30)
            if local_cluster_state.absent(profile, home, inventory):
                print('Remove orphaned GPU configuration', profile, flush=True)
                remove_path(config)
                remove_path(config.with_suffix('.owned'))
                continue
            owned_id = gpu_owner(config, user.pw_uid)
            if not owned_id and profile != explicit_profile:
                raise RuntimeError('ownership receipt missing; run make reset-kubernetes PROFILE=' + profile + ' to explicitly authorise deletion')
            identity = run(*local, 'docker', 'inspect', '--format', '{{.Id}}', profile, check=False)
            if profile != explicit_profile and (identity.returncode or identity.stdout.strip() != owned_id):
                raise RuntimeError('Original container cannot be verified; use explicit profile reset if intended')
            print('Delete GPU profile', profile, flush=True)
            with tempfile.TemporaryDirectory(prefix='tunnelbun-reset-') as tmp:
                os.chown(tmp, user.pw_uid, -1)
                scratch = Path(tmp)/'config'
                result = run(*local, 'KUBECONFIG='+str(scratch), 'minikube', 'delete', '-p', profile, check=False, timeout=180)
                if result.returncode:
                    # Only remove a verified node by immutable ID, never by name.
                    node_id = identity.stdout.strip()
                    if identity.returncode or node_id != owned_id or not re.fullmatch(r'[0-9a-f]{64}', node_id):
                        raise RuntimeError('Minikube deletion failed; profile and receipt retained')
                    run(*local, 'docker', 'rm', '-f', node_id, timeout=60)
                    run(*local, 'KUBECONFIG='+str(scratch), 'minikube', 'delete', '-p', profile, timeout=180)
            if not local_cluster_state.absent(profile, home, inventory):
                raise RuntimeError('Cluster artifacts remain after deletion; receipt retained')
            ordinary = home/'.kube/config'
            if ordinary.is_file() and not ordinary.is_symlink():
                run(*prefix, 'KUBECONFIG='+str(ordinary), 'kubectl', 'config', 'delete-context', profile, check=False)
            remove_path(config)
            remove_path(config.with_suffix('.owned'))
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            failures.append(profile+': '+str(exc))
    if failures:
        raise RuntimeError('Cluster cleanup incomplete; retry without losing ownership receipts: '+'; '.join(failures))
    if not clusters_only:
        remove_path(configdir)
    leftovers = [p for p in configs for p in (p, p.with_suffix('.owned')) if p.exists() or p.is_symlink()]
    if leftovers:
        raise RuntimeError('Dedicated cluster artifacts remain: '+', '.join(map(str, leftovers)))



def guard_local_setup(repo, proc=Path('/proc'), cancel=False):
    """Do not reset credentials or cluster state during an approved local job."""
    uid = os.environ.get('SUDO_UID', '')
    if not uid.isdecimal() or int(uid) == 0:
        return
    active_scripts = {'provision-local.py', 'provision-worker.py', 'gpu-setup.py', 'connect-gpu.sh'}
    pending = []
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
                    pending.append((name, process, args))
                    break
        except (OSError, ValueError):
            continue
    if cancel:
        for name, process, args in pending:
            if name != 'provision-local.py':
                continue
            import select
            try:
                fd = os.pidfd_open(int(process.name))
            except ProcessLookupError:
                continue
            try:
                current = [a for a in (process/'cmdline').read_bytes().split(b'\0') if a]
                if current != [os.fsencode(a) for a in args]:
                    raise RuntimeError('Provisioning process changed; retry uninstall')
                signal.pidfd_send_signal(fd, signal.SIGTERM)
                poll = select.poll()
                poll.register(fd, select.POLLIN)
                if not poll.poll(15000):
                    raise RuntimeError('Provisioning assistant did not stop; retry uninstall')
            finally:
                os.close(fd)
        return guard_local_setup(repo, proc, cancel=False)
    if pending:
        raise RuntimeError('Local cluster setup is still active. Finish or close the setup assistant and retry the reset.')


def guard_k3d_clusters(units):
    """Keep legacy proxy ownership evidence until the cluster is removed."""
    names = [u[len('tunnelbun-k3d-'):-len('.service')] for u in units
             if u.startswith('tunnelbun-k3d-')]
    if not names:
        return
    result = run('docker', '--host', 'unix:///var/run/docker.sock', 'ps', '-a',
                 '--format', '{{.Names}}', timeout=30)
    containers = result.stdout.splitlines()
    remaining = [name for name in names if any(
        re.fullmatch(r'k3d-'+re.escape(name)+r'-(?:server-[0-9]+|agent-[0-9]+|serverlb|tools)', c) for c in containers)]
    if remaining:
        raise RuntimeError('Legacy k3d clusters require explicit local removal before uninstall: '
                           + ', '.join(remaining) + '. Verify ownership, then run k3d cluster delete NAME as the management user and retry.')


def audit_reset(repo, units):
    """Fail closed if known host artifacts survive the reset."""
    paths = (*FILES, *DIRS, repo/'data', repo/'bin', repo/'.env', *unit_paths(units))
    remaining = [str(p) for p in map(Path, paths) if p.exists() or p.is_symlink()]
    remaining += ['process '+str(pid) for pid in owned_processes()]
    for link in json.loads(run('ip', '-j', '-d', 'link', 'show').stdout):
        if mesh_link(link):
            remaining.append('WireGuard interface '+link['ifname'])
    if shutil.which('nft'):
        for entry in json.loads(run('nft', '-j', 'list', 'tables').stdout)['nftables']:
            table = entry.get('table', {})
            if mesh_table(table.get('family'), table.get('name')):
                remaining.append('firewall table '+table['name'])
    for unit in units:
        status = run('systemctl', 'show', unit, '-p', 'ActiveState', '--value', check=False)
        if status.returncode and status.stdout.strip() != 'inactive':
            raise RuntimeError('Cannot verify service removal: '+unit)
        if status.stdout.strip() not in ('inactive', 'failed'):
            remaining.append('service '+unit)
    if remaining:
        raise RuntimeError('Residual Tunnelbun artifacts: '+', '.join(remaining))


def audit_local():
    uid = os.environ.get('SUDO_UID', '')
    if not uid.isdecimal() or int(uid) == 0:
        raise RuntimeError('Audit requires the original management user via sudo')
    home = Path(pwd.getpwuid(int(uid)).pw_dir)
    paths = [home/'.config/tunnelbun']
    paths += list((home/'.kube').glob('tunnelbun-*.config'))
    paths += list((home/'.kube').glob('tunnelbun-*.owned'))
    paths += list((home/'.config/systemd/user').glob('tunnelbun-connector-*.service'))
    paths += list((home/'.config/systemd/user/default.target.wants').glob('tunnelbun-connector-*.service'))
    remaining = [str(p) for p in paths if p.exists() or p.is_symlink()]
    if remaining:
        raise RuntimeError('Residual local artifacts: '+', '.join(remaining))


def reset(repo):
    if not Path('/run/systemd/system').is_dir():
        raise RuntimeError(
            'Run on the Linux systemd host, not inside a container without host systemd.')
    guard_agent_namespaces()
    guard_local_setup(repo, cancel=True)
    # Stop timer before resolver/agent; preserve binaries and credentials for ExecStopPost.
    units = cluster_units() + UNITS
    guard_k3d_clusters(units)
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
    audit_local()
    audit_reset(repo, units)
    print('Reset complete. Source and Git history retained. Shared packages, unrelated clusters, and live global sysctls retained.')
    print('Forget old WireGuard profiles and remove old CA trust from phones/browsers before re-enrolling.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit', action='store_true', help='read-only residual artifact audit')
    parser.add_argument('--yes', action='store_true',
                        help='confirm irreversible development reset')
    parser.add_argument("--clusters-only", action="store_true", help="reset local GPU clusters without uninstalling controller")
    parser.add_argument("--profile", help="explicitly authorize deletion of one local Minikube profile, even without receipt")
    args = parser.parse_args()
    if args.profile and (not args.clusters_only or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", args.profile)):
        parser.error("--profile requires --clusters-only and a valid profile name")
    repo = Path(__file__).resolve().parent.parent
    if os.geteuid() != 0:
        parser.error('run via make uninstall (sudo required)')
    if args.audit:
        if args.clusters_only or args.profile:
            parser.error('--audit cannot be combined with cluster reset')
        try:
            audit_local()
            audit_reset(repo, cluster_units() + UNITS)
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            parser.exit(1, f'Audit incomplete: {exc}\n')
        print('No known Tunnelbun host artifacts found.')
        return
    if args.clusters_only:
        print('DESTRUCTIVE: delete local GPU cluster workloads and volumes; controller retained.')
        if args.profile:
            print('Explicitly selected profile:', args.profile)
        if not args.yes and input('Type RESET to continue: ') != 'RESET':
            return
        try:
            guard_local_setup(repo, cancel=True)
            clean_local_clusters(repo, args.profile, clusters_only=True)
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            parser.exit(1, f'Cluster reset stopped: {exc}\n')
        return
    print('DESTRUCTIVE: remove all standard Tunnelbun host installations and this checkout\'s data/, bin/, .env.')
    print('Also removes the invoking user’s Tunnelbun connector configuration and verified Tunnelbun-owned GPU profiles, including their workloads and volumes. Unverified profiles require explicit reset before uninstall can complete.')
    print('Repository:', repo)
    print('All users, signing keys, TLS CA, invitations and device credentials will be lost.')
    if not args.yes and input('Type RESET to continue: ') != 'RESET':
        print('Cancelled; nothing removed.')
        return
    try:
        reset(repo)
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f'Reset stopped: {exc}', file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
