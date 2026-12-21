#!/usr/bin/env python3
"""Run an encrypted snapshot with an explicit online or offline policy."""
import datetime
import os
from pathlib import Path
import stat
import re
import fcntl
import sys
import tempfile
sys.path.insert(0, str(Path(__file__).resolve().parent))
import backup


def prune(directory, keep):
    if not 1 <= keep <= 3650:
        raise ValueError('Retention must be between 1 and 3650 snapshots')
    candidates = []
    for path in directory.iterdir():
        if not re.fullmatch(r'tunnelbun-\d{8}T\d{12}Z\.gpg', path.name):
            continue
        st = path.lstat()
        if stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o077:
            candidates.append(path)
    for path in sorted(candidates, reverse=True)[keep:]:
        path.unlink()


def run(directory, credential, now=None, keep=14, online=False, dsn_file=None):
    st = directory.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
        raise ValueError('Backup directory must be root-owned and private')
    fd = os.open(credential, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
            raise ValueError('Unsafe backup credential')
        password = f.read(1026).decode('utf-8').removesuffix('\n')
    if not 16 <= len(password.encode()) <= 1024 or '\n' in password or '\r' in password:
        raise ValueError('Invalid backup credential')
    stamp = (now or datetime.datetime.now(datetime.timezone.utc)).strftime('%Y%m%dT%H%M%S%fZ')
    target = directory / ('tunnelbun-' + stamp + '.gpg')
    if not 1 <= keep <= 3650:
        raise ValueError('Invalid backup retention')
    lock = os.open(directory / '.schedule.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        st = os.fstat(lock)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
            raise ValueError('Unsafe backup lock')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        backup.backup(target, password, online=online, dsn_file=dsn_file)
        # Do not retire a known-good snapshot until the new encrypted archive
        # has survived authenticated decryption and structural restore checks.
        try:
            with tempfile.TemporaryDirectory(prefix='.verify-', dir=directory) as temp:
                backup.restore(target, password, Path(temp)/'stage')
        except BaseException:
            target.unlink(missing_ok=True)
            raise
        prune(directory, keep)
    finally:
        os.close(lock)
    print('Encrypted snapshot:', target)
    return target


if __name__ == '__main__':
    try:
        if os.geteuid() != 0:
            raise ValueError('Root required')
        os.umask(0o077)
        mode = os.environ.get('BACKUP_MODE', 'offline')
        if mode not in ('offline', 'online'):
            raise ValueError('BACKUP_MODE must be offline or online')
        dsn = os.environ.get('BACKUP_DSN_FILE')
        run(Path('/var/backups/tunnelbun'), Path(os.environ['CREDENTIALS_DIRECTORY']) / 'backup-passphrase',
            keep=int(os.environ.get('BACKUP_KEEP', '14')), online=mode == 'online',
            dsn_file=Path(dsn) if dsn else None)
    except (OSError, ValueError, KeyError) as exc:
        print('Scheduled backup failed:', exc, file=sys.stderr)
        sys.exit(1)
