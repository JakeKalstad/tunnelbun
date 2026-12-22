#!/usr/bin/env python3
"""Encrypted controller snapshots. Online backup is opt-in; SQLite backup API and PostgreSQL native dumps."""
import argparse
import base64
import contextlib
import ctypes
import io
import fcntl
import getpass
import json
import os
from pathlib import Path
import re
import resource
import time
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile

STATE = Path('/var/lib/tunnelbun')
CONFIG = Path('/etc/tunnelbun')
STAGING = Path('/var/lib/tunnelbun-restore')
REQUIRED = {'state/state.sqlite3', 'state/state.sqlite3.relational-installation', 'state/state.sqlite3.identity-key',
            'state/tls/authority.json', 'state/tls/ca.crt', 'config/control.env'}
PG_DUMP_MEMBER = 'state/database.pgdump'
COMMON_REQUIRED = REQUIRED - {'state/state.sqlite3'}
OPTIONAL = {'state/turn.json', 'config/turn.conf', 'config/turn.nft'}
MAX_SIZE = 128*1024*1024


@contextlib.contextmanager
def locks(state):
    with contextlib.ExitStack() as stack:
        for name in ('state.sqlite3.lock',):
            fd = os.open(state/name, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
            f = stack.enter_context(os.fdopen(fd, 'rb+'))
            if not stat.S_ISREG(os.fstat(fd).st_mode) or os.fstat(fd).st_mode & 0o077:
                raise ValueError('Unsafe controller lock file')
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError(
                    'Controller state is in use. Stop tunnelbun before backup.') from None
        yield


def source_files(state, config, required=REQUIRED):
    for name in sorted(required | OPTIONAL):
        kind, relative = name.split('/', 1)
        path = (state if kind == 'state' else config)/relative
        if not path.exists() and name in OPTIONAL:
            continue
        if not path.is_file() or path.is_symlink() or any(p.is_symlink() for p in path.parents):
            raise ValueError('Missing or unsafe snapshot member: '+name)
        yield name, path


def verify_database(path, marker):
    for suffix in ('-journal', '-wal', '-shm'):
        if os.path.lexists(str(path)+suffix):
            raise ValueError('SQLite sidecar exists; cleanly stop the controller before backup')
    try:
        with contextlib.closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro&immutable=1', uri=True)) as db:
            db.execute('PRAGMA trusted_schema=OFF')
            if db.execute('SELECT version FROM tunnelbun_schema').fetchall() not in ([(4,)], [(5,)]) or db.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
                raise ValueError('Invalid relational SQLite schema or integrity check')
            if db.execute('PRAGMA foreign_key_check').fetchall():
                raise ValueError('Invalid relational references')
            for table in ('network_repository_state', 'identity_repository_state', 'identity_policy', 'audit_cursor'):
                if db.execute(f'SELECT id FROM {table}').fetchall() != [(1,)]:
                    raise ValueError('Incomplete relational installation: '+table)
            if db.execute('SELECT instance FROM controller_installation WHERE id=1').fetchall() != [(marker['instance'],)]:
                raise ValueError('Database installation does not match marker')
            if db.execute('SELECT COUNT(*) FROM signing_keys WHERE active=true').fetchone() != (1,):
                raise ValueError('Missing active signing key')
            if db.execute('SELECT last_id FROM audit_cursor WHERE id=1').fetchone() != db.execute('SELECT COALESCE(MAX(id),0) FROM audit_events').fetchone() or db.execute('SELECT COUNT(*) FROM audit_events').fetchone() != db.execute('SELECT last_id FROM audit_cursor WHERE id=1').fetchone() or db.execute('SELECT 1 FROM audit_events WHERE id<=0 LIMIT 1').fetchone():
                raise ValueError('Invalid audit cursor')
            if db.execute("SELECT source FROM audit_events GROUP BY source HAVING MIN(sequence)<>1 OR MAX(sequence)<>COUNT(*) OR source NOT IN ('network','identity')").fetchone():
                raise ValueError('Invalid domain audit sequence')
    except (sqlite3.Error, TypeError, UnicodeError) as e:
        raise ValueError('Invalid relational SQLite database') from e


def verify_marker(path):
    marker = json.loads(read_metadata(path))
    if not isinstance(marker, dict) or marker.get('version') != 1 or marker.get('driver') not in ('sqlite', 'postgres') or not isinstance(marker.get('instance'), str) or not marker['instance']:
        raise ValueError('Invalid database installation marker')
    return marker


def private_dsn(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or (st.st_uid != os.geteuid() and st.st_uid != path.parent.stat().st_uid):
            raise ValueError('Unsafe PostgreSQL DSN file (must be owned by invoking user and private)')
        dsn = f.read(16385).decode('utf-8').strip()
    if not dsn or len(dsn) > 16384 or any(c in dsn for c in ('\n', '\r', '\0')):
        raise ValueError('Invalid PostgreSQL DSN')
    return dsn


class ConninfoOption(ctypes.Structure):
    _fields_ = [(name, ctypes.c_char_p) for name in
                ('keyword', 'envvar', 'compiled', 'val', 'label', 'dispchar')] + [('dispsize', ctypes.c_int)]


def pg_options(dsn):
    # Use the same libpq parser as the native client for URI and keyword DSNs.
    # Do not place a password in argv or depend on shell interpolation.
    try:
        lib = ctypes.CDLL('libpq.so.5')
    except OSError:
        raise ValueError('PostgreSQL client library is required') from None
    lib.PQconninfoParse.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.PQconninfoParse.restype = ctypes.POINTER(ConninfoOption)
    lib.PQconninfoFree.argtypes = [ctypes.POINTER(ConninfoOption)]
    lib.PQfreemem.argtypes = [ctypes.c_void_p]
    message = ctypes.c_void_p()
    options = lib.PQconninfoParse(dsn.encode(), ctypes.byref(message))
    try:
        if not options:
            raise ValueError('Invalid PostgreSQL connection string')
        result = {}
        i = 0
        while options[i].keyword is not None:
            row = options[i]
            if row.val is not None:
                key, value = row.keyword.decode(), row.val.decode()
                if key == 'service' or value != value.strip() or any(c in value for c in ('\n', '\r', '\0')):
                    raise ValueError('Unsupported PostgreSQL backup connection option')
                result[key] = value
            i += 1
        if not result.get('dbname'):
            raise ValueError('PostgreSQL backup requires an explicit database name')
        return result
    finally:
        if options:
            lib.PQconninfoFree(options)
        if message:
            lib.PQfreemem(message)


@contextlib.contextmanager
def pg_environment(path):
    options = pg_options(private_dsn(path))
    options.setdefault('connect_timeout', '10')
    with tempfile.TemporaryDirectory(prefix='tunnelbun-pg-') as home:
        service = Path(home)/'service.conf'
        with os.fdopen(os.open(service, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as f:
            f.write('[tunnelbun_backup]\n')
            for key, value in options.items():
                f.write(f'{key}={value}\n')
        yield {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'PGSERVICEFILE': str(service),
               'PGSERVICE': 'tunnelbun_backup', 'HOME': home}


def pg_run(args, env, **kwargs):
    # Do not include native tool stderr in user-facing errors (DSN may be sensitive).
    try:
        return subprocess.run(args, env=env, stderr=subprocess.DEVNULL,
                              timeout=240, check=True, **kwargs)
    except (OSError, subprocess.SubprocessError):
        raise ValueError('PostgreSQL native operation failed; check client tools, permissions and connectivity') from None


def limit_dump():
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_SIZE, MAX_SIZE))


def verify_postgres(env, marker):
    q = "SELECT (SELECT version FROM tunnelbun_schema) IN (4,5) AND (SELECT instance FROM controller_installation WHERE id=1) = :'instance' AND (SELECT count(*) FROM signing_keys WHERE active)=1 AND (SELECT count(*) FROM network_repository_state WHERE id=1)=1 AND (SELECT count(*) FROM identity_repository_state WHERE id=1)=1 AND (SELECT count(*) FROM identity_policy WHERE id=1)=1 AND (SELECT count(*) FROM audit_cursor WHERE id=1)=1 AND (SELECT last_id FROM audit_cursor WHERE id=1)=(SELECT COALESCE(MAX(id),0) FROM audit_events) AND (SELECT last_id FROM audit_cursor WHERE id=1)=(SELECT count(*) FROM audit_events) AND NOT EXISTS (SELECT 1 FROM audit_events WHERE id<=0) AND NOT EXISTS (SELECT source FROM audit_events GROUP BY source HAVING MIN(sequence)<>1 OR MAX(sequence)<>COUNT(*) OR source NOT IN ('network','identity'));"
    result = pg_run(['psql', '-X', '-w', '--dbname=service=tunnelbun_backup', '-At', '-v', 'ON_ERROR_STOP=1', '-v', 'instance='+marker['instance']], env,
                    input=q.encode(), stdout=subprocess.PIPE)
    if result.stdout.strip() != b't':
        raise ValueError('PostgreSQL installation does not match marker or is incomplete')


def sqlite_snapshot(source, target):
    # SQLite backup API copies a consistent database even while WAL writes occur.
    if source.is_symlink() or not source.is_file():
        raise ValueError('Missing or unsafe SQLite database')
    deadline = time.monotonic() + 120
    def progress(status, remaining, total):
        if time.monotonic() > deadline or total * page_size > MAX_SIZE:
            raise ValueError('SQLite snapshot exceeded time or size limit')
    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    with contextlib.closing(sqlite3.connect(source.resolve().as_uri()+'?mode=ro', uri=True, timeout=5)) as src:
        page_size = src.execute('PRAGMA page_size').fetchone()[0]
        with contextlib.closing(sqlite3.connect(target)) as dst:
            src.backup(dst, pages=256, progress=progress, sleep=0.05)
            dst.execute('PRAGMA journal_mode=DELETE')


def read_metadata(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > 1024*1024:
            raise ValueError('Invalid or oversized snapshot metadata')
        data = f.read(1024*1024+1)
        if len(data) > 1024*1024:
            raise ValueError('Oversized snapshot metadata')
        return data


def validate_identity_key(data):
    try:
        value = json.loads(data)
        if not isinstance(value, str) or len(base64.b64decode(value, validate=True)) != 32:
            raise ValueError('invalid key')
    except (ValueError, TypeError) as e:
        raise ValueError('Invalid identity encryption key') from e


def pack(stream, state, config, online=False, dsn_file=None):
    marker = verify_marker(state/'state.sqlite3.relational-installation')
    required = REQUIRED if marker['driver'] == 'sqlite' else COMMON_REQUIRED
    files = list(source_files(state, config, required))
    # Metadata is copied before and checked after snapshot creation. Online mode
    # assumes no concurrent install/upgrade/CA rotation; reject detectable changes.
    metadata = {name: read_metadata(path) for name, path in files if name != 'state/state.sqlite3'}
    validate_identity_key(metadata['state/state.sqlite3.identity-key'])
    if (state/'state.sqlite3.identity-key').stat().st_mode & 0o077:
        raise ValueError('Unsafe identity encryption key permissions')
    if json.loads(metadata['state/state.sqlite3.relational-installation']) != marker:
        raise ValueError('Installation marker changed during snapshot')
    if sum(map(len, metadata.values())) > MAX_SIZE:
        raise ValueError('Snapshot metadata exceeds size limit')
    with tempfile.TemporaryDirectory(prefix='.tunnelbun-snapshot-') as work:
        work = Path(work)
        if marker['driver'] == 'postgres':
            native = work/'database.pgdump'
            with pg_environment(dsn_file or state/'database-dsn') as env:
                verify_postgres(env, marker)
                with os.fdopen(os.open(native, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as out:
                    pg_run(['pg_dump', '-w', '--dbname=service=tunnelbun_backup', '--format=custom', '--no-owner', '--no-privileges'], env, stdout=out, preexec_fn=limit_dump)
                pg_run(['pg_restore', '--list', str(native)], env, stdout=subprocess.DEVNULL)
                verify_postgres(env, marker)
            files.append((PG_DUMP_MEMBER, native))
        elif online:
            native = work/'state.sqlite3'
            sqlite_snapshot(state/'state.sqlite3', native)
            verify_database(native, marker)
            files = [(name, native if name == 'state/state.sqlite3' else path) for name,path in files]
        else:
            verify_database(state/'state.sqlite3', marker)
        if any(read_metadata(path) != metadata[name] for name,path in files if name in metadata):
            raise ValueError('Controller metadata changed during snapshot')
        total = 0
        with tarfile.open(fileobj=stream, mode='w|') as archive:
            for name, path in files:
                with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
                    st = os.fstat(f.fileno())
                    total += len(metadata[name]) if name in metadata else st.st_size
                    if not stat.S_ISREG(st.st_mode) or total > MAX_SIZE:
                        raise ValueError('Snapshot contains an invalid or oversized file')
                    item = tarfile.TarInfo(name)
                    item.size = st.st_size
                    item.mode = 0o600
                    if name in metadata:
                        data = metadata[name]
                        item.size = len(data)
                        archive.addfile(item, io.BytesIO(data))
                    else:
                        archive.addfile(item, f)


def unpack(stream, dest):
    seen = set()
    total = 0
    with tarfile.open(fileobj=stream, mode='r|') as archive:
        for item in archive:
            if item.name not in REQUIRED | OPTIONAL | {PG_DUMP_MEMBER} or item.name in seen or not item.isfile() or item.size < 0:
                raise ValueError('Unexpected snapshot member')
            seen.add(item.name)
            total += item.size
            if total > MAX_SIZE:
                raise ValueError('Snapshot size limit exceeded')
            target = dest/item.name
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as out:
                with archive.extractfile(item) as src:
                    shutil.copyfileobj(src, out)
                out.flush()
                os.fsync(out.fileno())
    if not COMMON_REQUIRED.issubset(seen):
        raise ValueError('Incomplete controller snapshot')
    if not isinstance(json.loads((dest/'state/tls/authority.json').read_text()), dict):
        raise ValueError('Invalid CA JSON')
    validate_identity_key((dest/'state/state.sqlite3.identity-key').read_bytes())
    marker = verify_marker(dest/'state/state.sqlite3.relational-installation')
    if marker['driver'] == 'sqlite':
        if 'state/state.sqlite3' not in seen or PG_DUMP_MEMBER in seen:
            raise ValueError('SQLite snapshot database member mismatch')
        verify_database(dest/'state/state.sqlite3', marker)
    elif PG_DUMP_MEMBER not in seen or 'state/state.sqlite3' in seen:
        raise ValueError('PostgreSQL snapshot database member mismatch')
    elif (dest/PG_DUMP_MEMBER).stat().st_size < 5:
        raise ValueError('Invalid PostgreSQL dump')
    else:
        with (dest/PG_DUMP_MEMBER).open('rb') as f:
            if f.read(5) != b'PGDMP':
                raise ValueError('Invalid PostgreSQL dump format')
    # Consume remaining encrypted plaintext so gpg must authenticate the complete stream.
    remaining = 0
    while chunk := stream.read(65536):
        remaining += len(chunk)
        if remaining > 65536:
            raise ValueError('Unexpected trailing snapshot data')


@contextlib.contextmanager
def cipher(password, encrypt, **kwargs):
    # A fresh private home avoids user-specific GnuPG configuration and keyrings.
    with tempfile.TemporaryDirectory(prefix='tunnelbun-gpg-') as home:
        fd, w = os.pipe()
        try:
            os.write(w, password.encode()+b'\n')
            os.close(w)
            w = -1
            cmd = ['/usr/bin/gpg', '--homedir', home, '--no-options', '--batch', '--no-tty',
                   '--pinentry-mode', 'loopback', '--no-symkey-cache', '--passphrase-fd', str(fd), '--output', '-']
            cmd += ['--symmetric', '--cipher-algo',
                    'AES256'] if encrypt else ['--decrypt']
            env = {'PATH': '/usr/bin:/bin', 'HOME': home, 'LANG': 'C.UTF-8'}
            p = subprocess.Popen(cmd, pass_fds=(fd,), env=env, **kwargs)
        finally:
            os.close(fd)
            if w >= 0:
                os.close(w)
        try:
            yield p
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
            subprocess.run(['/usr/bin/gpgconf', '--homedir', home, '--kill', 'gpg-agent'],
                           env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def passphrase(confirm):
    with open('/dev/tty', 'w') as tty:
        value = getpass.getpass('Backup passphrase: ', stream=tty)
        if not 16 <= len(value.encode()) <= 1024 or '\n' in value or '\r' in value:
            raise ValueError('Passphrase must contain 16–1024 bytes')
        if confirm and value != getpass.getpass('Confirm passphrase: ', stream=tty):
            raise ValueError('Passphrases do not match')
        return value


def backup(path, password, state=STATE, config=CONFIG, online=False, dsn_file=None):
    # Publish only a completed, fsynced encrypted archive. The temporary
    # sibling is never selected by retention and the hard link cannot clobber.
    if path.exists() or path.is_symlink():
        raise FileExistsError(path)
    with (contextlib.nullcontext() if online else locks(state)):
        fd, temporary = tempfile.mkstemp(prefix='.tunnelbun-backup-', dir=path.parent)
        temporary = Path(temporary)
        try:
            with os.fdopen(fd, 'wb') as out:
                with cipher(password, True, stdin=subprocess.PIPE, stdout=out) as p:
                    with p.stdin:
                        pack(p.stdin, state, config, online=online, dsn_file=dsn_file)
                    if p.wait() != 0:
                        raise ValueError('Encryption failed')
                    out.flush()
                    os.fsync(out.fileno())
            os.link(temporary, path, follow_symlinks=False)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)


def restore(path, password, dest):
    # Only publish the staged tree once decryption and the archive checks succeeded.
    if dest.exists() or dest.is_symlink():
        raise ValueError('Staging name already exists')
    tmp = Path(tempfile.mkdtemp(prefix='.restore-', dir=dest.parent))
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as src:
            if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
                raise ValueError('Backup must be a regular file')
            with cipher(password, False, stdin=src, stdout=subprocess.PIPE) as p:
                with p.stdout:
                    unpack(p.stdout, tmp)
                if p.wait() != 0:
                    raise ValueError(
                        'Backup decryption or integrity verification failed')
        if (tmp/PG_DUMP_MEMBER).exists():
            pg_run(['pg_restore', '--list', str(tmp/PG_DUMP_MEMBER)], {'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','HOME':'/nonexistent'}, stdout=subprocess.DEVNULL)
        if dest.exists() or dest.is_symlink():
            raise ValueError('Staging name already exists')
        tmp.rename(dest)
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)


def restore_postgres(stage, dsn_file):
    """Restore a trusted, authenticated snapshot to a dedicated empty database.

    Never cleans or overwrites a live database. Caller must keep the target
    isolated from other writers until the recovery drill is complete.
    """
    marker = verify_marker(stage/'state/state.sqlite3.relational-installation')
    if marker['driver'] != 'postgres':
        raise ValueError('Not a PostgreSQL snapshot')
    dump = stage/PG_DUMP_MEMBER
    with pg_environment(dsn_file) as env:
        query = "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%' AND n.nspname NOT LIKE 'pg_temp_%';"
        result = pg_run(['psql','-X','-w','--dbname=service=tunnelbun_backup','-At','-v','ON_ERROR_STOP=1'], env, input=query.encode(), stdout=subprocess.PIPE)
        if result.stdout.strip() != b'0':
            raise ValueError('PostgreSQL recovery target is not empty; refusing restore')
        pg_run(['pg_restore','-w','--dbname=service=tunnelbun_backup','--single-transaction','--exit-on-error','--no-owner','--no-privileges',str(dump)], env, stdout=subprocess.DEVNULL)
        verify_postgres(env, marker)


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument('action', choices=['backup', 'restore-check', 'restore-postgres'])
    a.add_argument('archive', type=Path)
    a.add_argument('--name')
    a.add_argument('--online', action='store_true', help='Online snapshot; no concurrent install, upgrade or CA rotation')
    a.add_argument('--dsn-file', type=Path, help='Override private PostgreSQL source DSN file')
    args = a.parse_args()
    if os.geteuid() != 0:
        raise ValueError('Run with sudo on the trusted host')
    os.umask(0o077)
    if args.action == 'backup':
        if args.name:
            raise ValueError('--name is only for restore-check')
        backup(args.archive, passphrase(True), online=args.online, dsn_file=args.dsn_file)
        print('Encrypted backup created (root-only):', args.archive)
    else:
        if args.online or (args.action == 'restore-check' and args.dsn_file):
            raise ValueError('Invalid restore options')
        if args.action == 'restore-postgres' and not args.dsn_file:
            raise ValueError('Provide --dsn-file for a dedicated EMPTY recovery database')
        if not args.name or not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9-]{0,63}', args.name):
            raise ValueError('Provide --name with a new staging name')
        STAGING.mkdir(mode=0o700, exist_ok=True)
        st = STAGING.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
            raise ValueError('Unsafe restore staging directory')
        with open(STAGING/'.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            restore(args.archive, passphrase(False), STAGING/args.name)
            if args.action == 'restore-postgres':
                restore_postgres(STAGING/args.name, args.dsn_file)
                print('PostgreSQL recovery database restored and structurally verified. Live controller was NOT switched.')
        print('Decrypted snapshot structurally verified in', STAGING/args.name,
              '(root-only). Live state was NOT modified. Test on a separate host and remove staging plaintext when finished.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError, EOFError) as e:
        print('Backup operation failed:', e, file=sys.stderr)
        sys.exit(1)
