"""Local, explicitly approved systemd user service; no controller shell access."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ID = re.compile(r'[A-Za-z0-9_-]{43}\Z')
MARKER = '# Managed by Tunnelbun cluster connector\n'


def unit_name(cid):
    if not ID.fullmatch(cid):
        raise ValueError('Invalid connector identity')
    return 'tunnelbun-connector-' + cid + '.service'


def quote(value):
    value = str(value)
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError('Unsupported service path')
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"').replace('%', '%%').replace('$', '$$') + '"'


def unit_text(script, config):
    command = ' '.join(map(quote, (sys.executable, '-I', script, '--config', config, 'managed-run')))
    return MARKER + '[Unit]\nDescription=Tunnelbun Kubernetes connector\nStartLimitIntervalSec=0\n\n[Service]\nType=simple\nExecStart=' + command + '\nRestart=on-failure\nRestartSec=15s\nUMask=0077\nNoNewPrivileges=yes\n\n[Install]\nWantedBy=default.target\n'


def systemctl(*args):
    p = subprocess.run(['systemctl', '--user', *args], capture_output=True, timeout=30)
    if p.returncode:
        raise RuntimeError('User service operation failed; check systemctl --user status locally.')


def install(cid, script, config, root=None):
    root = root or Path.home()/'.config/systemd/user'
    root.mkdir(parents=True, exist_ok=True)
    path = root/unit_name(cid)
    if path.is_symlink() or (path.exists() and not path.read_text().startswith(MARKER)):
        raise RuntimeError('Existing unrelated service refused')
    fd, tmp = tempfile.mkstemp(dir=root)
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(unit_text(script.resolve(), config.resolve()))
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)
    systemctl('daemon-reload')
    systemctl('enable', '--now', path.name)
    systemctl('restart', path.name)


def stop(cid):
    systemctl('disable', '--now', unit_name(cid))
