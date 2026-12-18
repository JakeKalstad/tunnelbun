#!/usr/bin/env python3
"""Install a dedicated private coturn instance. Run as the development user."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent


def address(value):
    ip = ipaddress.IPv4Address(value)
    if not any(ip in ipaddress.IPv4Network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
        raise ValueError('TURN_IP must be an assigned private IPv4 address')
    return str(ip)


def render(ip, secret):
    ip = address(ip)
    if len(secret) != 64 or any(c not in '0123456789abcdef' for c in secret):
        raise ValueError('Invalid existing TURN secret')
    config = f'''listening-ip={ip}
relay-ip={ip}
listening-port=3478
min-port=49160
max-port=49259
realm=tunnelbun
fingerprint
use-auth-secret
static-auth-secret={secret}
no-tls
no-dtls
no-cli
no-tcp-relay
no-multicast-peers
no-auth-pings
no-dynamic-ip-list
no-dynamic-realms
user-quota=8
total-quota=64
max-bps=2000000
max-allocate-lifetime=600
denied-peer-ip=0.0.0.0-255.255.255.255
denied-peer-ip=::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
allowed-peer-ip={ip}
pidfile=/run/tunnelbun-turn/turn.pid
userdb=/run/tunnelbun-turn/turndb
log-file=stdout
'''
    # Allow relay-to-relay only; coturn peer IP rules do not restrict ports.
    nft = f'''add table inet tunnelbun_turn
flush table inet tunnelbun_turn
add chain inet tunnelbun_turn output {{ type filter hook output priority -10; policy accept; }}
add rule inet tunnelbun_turn output meta skuid "tunnelbun-turn" udp sport 49160-49259 ip daddr {ip} udp dport 49160-49259 accept
add rule inet tunnelbun_turn output meta skuid "tunnelbun-turn" udp sport 49160-49259 drop
'''
    return config, nft


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ip', default='auto',
                   help='assigned private IPv4 or auto (overlay interface)')
    p.add_argument('--interface', default='bun0')
    p.add_argument('--config', default=None)
    p.add_argument('--installed', action='store_true',
                   help='standard systemd controller state')
    a = p.parse_args()
    if os.geteuid() == 0:
        p.error('Run make turn-setup as the development user, not with sudo')
    for binary in ('turnserver', 'nft', 'ip', 'systemctl'):
        if not shutil.which(binary) and not Path('/usr/sbin', binary).exists():
            p.error(
                f'{binary} missing. Install coturn and nftables: sudo apt install coturn nftables')
    interfaces = json.loads(
        run('ip', '-j', '-4', 'addr', 'show', capture_output=True, text=True).stdout)
    if a.ip == 'auto':
        candidates = [x['local'] for i in interfaces if i.get('ifname') == a.interface and 'UP' in i.get(
            'flags', []) for x in i.get('addr_info', []) if x.get('scope') == 'global' and x.get('local')]
        if len(candidates) != 1:
            p.error(
                f'Expected exactly one IPv4 address on active {a.interface}; run sudo tunnelbunctl doctor and restore the tunnel first. Or explicitly select TURN_IP.')
        a.ip = candidates[0]
    try:
        ip = address(a.ip)
    except ValueError as e:
        p.error(str(e))
    if not any(x.get('local') == ip for i in interfaces for x in i.get('addr_info', [])):
        p.error(
            f'{ip} is not assigned on this host. Choose the actual LAN or overlay address.')
    if subprocess.run(['systemctl', 'is-active', '--quiet', 'coturn.service']).returncode == 0:
        p.error('Distribution coturn.service is running. If unused, stop and disable it first; existing TURN services are not modified.')
    if a.installed and a.config:
        p.error('Select installed or an explicit config path, not both')
    path = Path('/var/lib/tunnelbun/turn.json' if a.installed else a.config or ROOT /
                'data/turn.json').expanduser()
    if a.installed:
        # Access private state as its owner, not via a world-readable copy.
        code = """from pathlib import Path
p = Path('/var/lib/tunnelbun/turn.json')
if p.exists():
    if not p.is_file() or p.stat().st_mode & 0o077:
        raise ValueError('TURN config is not a private regular file')
    print(p.read_text())
"""
        existing = run('sudo', '-u', 'tunnelbun', 'python3', '-I',
                       '-c', code, capture_output=True, text=True).stdout.strip()
        secret = json.loads(existing)[
            'secret'] if existing else secrets.token_hex(32)
    else:
        path = path.resolve()
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path.exists():
            if stat.S_IMODE(path.stat().st_mode) & 0o077:
                p.error('Existing TURN config must be private (0600)')
            secret = json.loads(path.read_text())['secret']
        else:
            secret = secrets.token_hex(32)
    config, nft = render(ip, secret)
    with tempfile.TemporaryDirectory(prefix='tunnelbun-turn-') as tmp:
        tmp = Path(tmp)
        for name, value in [('turn.conf', config), ('turn.nft', nft)]:
            f = tmp / name
            f.write_text(value)
            f.chmod(0o600)
        run('sudo', '-v')
        if subprocess.run(['getent', 'passwd', 'tunnelbun-turn'], stdout=subprocess.DEVNULL).returncode:
            run('sudo', 'useradd', '--system', '--user-group',
                '--no-create-home', '--shell', '/usr/sbin/nologin', 'tunnelbun-turn')
        if subprocess.run(['systemctl', 'is-active', '--quiet', 'tunnelbun-turn.service']).returncode == 0:
            run('sudo', 'systemctl', 'stop', 'tunnelbun-turn.service')
        run('sudo', 'mkdir', '-p', '/etc/tunnelbun')
        for name in ('turn.conf', 'turn.nft'):
            run('sudo', 'install', '-o', 'root', '-g', 'root', '-m',
                '0600', str(tmp / name), '/etc/tunnelbun/' + name)
        run('sudo', 'install', '-m', '0644', str(ROOT / 'deploy/tunnelbun-turn.service'),
            '/etc/systemd/system/tunnelbun-turn.service')
        run('sudo', 'nft', '-c', '-f', '/etc/tunnelbun/turn.nft')
        run('sudo', 'systemctl', 'daemon-reload')
        run('sudo', 'systemctl', 'enable', '--now', 'tunnelbun-turn.service')
        run('sudo', 'systemctl', 'is-active', 'tunnelbun-turn.service')
    payload = json.dumps({'address': ip, 'secret': secret}) + '\n'
    if a.installed:
        code = '''import os, sys, tempfile
fd, temp = tempfile.mkstemp(prefix='.turn-', dir='/var/lib/tunnelbun')
try:
    with os.fdopen(fd, 'w') as f:
        f.write(sys.stdin.read()); f.flush(); os.fsync(f.fileno())
    os.replace(temp, '/var/lib/tunnelbun/turn.json')
finally:
    if os.path.exists(temp): os.unlink(temp)
'''
        run('sudo', '-u', 'tunnelbun', 'python3', '-I',
            '-c', code, input=payload, text=True)
    else:
        fd, temp = tempfile.mkstemp(prefix='.turn-', dir=path.parent)
        try:
            with os.fdopen(fd, 'w') as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp, path)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)
    print(
        f'STUN/TURN configured at {ip}:3478 (UDP and TCP). Restart Tunnelbun to load {path}.')
    print('If UFW is active, allow TCP/UDP 3478 only from the intended LAN or mesh interface. Do not expose this relay publicly.')
    print('Run make turn-check, then create a new room and select Relay only on both devices.')


if __name__ == '__main__':
    main()
