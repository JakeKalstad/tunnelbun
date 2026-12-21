import contextlib
import base64
import json
import sqlite3
import importlib.util
import pathlib
import unittest
import tempfile
import io
import tarfile
import os
import fcntl
import shutil
from unittest import mock
import subprocess
p = pathlib.Path(__file__).resolve().parents[1]/'deploy/backup.py'
s = importlib.util.spec_from_file_location('backup', p)
m = importlib.util.module_from_spec(s)
s.loader.exec_module(m)


class TestBackup(unittest.TestCase):
    def fixture(self, base):
        for name in m.REQUIRED:
            p = base/name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text('{}' if name.endswith('.json') else 'test fixture')
        key = base/'state/state.sqlite3.identity-key'
        key.write_text(json.dumps(base64.b64encode(bytes(32)).decode()))
        key.chmod(0o600)
        db = base/'state/state.sqlite3'
        db.unlink()
        with contextlib.closing(sqlite3.connect(db)) as c:
            schema = pathlib.Path(__file__).resolve().parents[1]/'internal/relational/schema.sql'
            c.executescript(schema.read_text())
            c.executescript("""CREATE TABLE tunnelbun_schema(version INTEGER NOT NULL); INSERT INTO tunnelbun_schema VALUES(4);
                INSERT INTO controller_installation(id,instance) VALUES(1,'fixture');
                INSERT INTO network_repository_state VALUES(1);
                INSERT INTO identity_repository_state VALUES(1);
                INSERT INTO identity_policy VALUES(1,false);
                INSERT INTO signing_keys VALUES('key',X'01',true,'');""")
            c.commit()
        (base/'state/state.sqlite3.relational-installation').write_text('{"version":1,"driver":"sqlite","instance":"fixture"}')
        for name in ('state.sqlite3.lock',):
            p = base/'state'/name
            p.touch(mode=0o600)

    def test_roundtrip_tar(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            self.fixture(p)
            b = io.BytesIO()
            m.pack(b, p/'state', p/'config')
            b.seek(0)
            dest = p/'stage'
            dest.mkdir()
            m.unpack(b, dest)
            for n in m.REQUIRED:
                self.assertEqual((p/n).read_bytes(), (dest/n).read_bytes())
                self.assertEqual((dest/n).stat().st_mode & 0o777, 0o600)

    def test_initialization_marker_roundtrip_and_validation(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            self.fixture(p)
            marker = p/'state/state.sqlite3.relational-installation'
            marker.write_text('{"version":1,"driver":"sqlite","instance":"fixture"}')
            marker.chmod(0o600)
            b = io.BytesIO()
            m.pack(b, p/'state', p/'config')
            b.seek(0)
            dest = p/'stage'
            dest.mkdir()
            m.unpack(b, dest)
            self.assertEqual(
                (dest/'state/state.sqlite3.relational-installation').read_bytes(), marker.read_bytes())
            marker.write_text('{"version":99}')
            b = io.BytesIO()
            with self.assertRaises(ValueError):
                m.pack(b, p/'state', p/'config')

    def test_reject_traversal_and_symlink(self):
        for name, kind in [('../escape', tarfile.REGTYPE), ('state/state.sqlite3', tarfile.SYMTYPE)]:
            with tempfile.TemporaryDirectory() as d:
                b = io.BytesIO()
                with tarfile.open(fileobj=b, mode='w') as a:
                    t = tarfile.TarInfo(name)
                    t.type = kind
                    t.linkname = '/etc/passwd'
                    a.addfile(t)
                b.seek(0)
                with self.assertRaises(ValueError):
                    m.unpack(b, pathlib.Path(d))

    def test_lock_in_use(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            self.fixture(p)
            with open(p/'state/state.sqlite3.lock', 'rb+') as f:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(ValueError):
                    with m.locks(p/'state'):
                        pass

    def test_online_sqlite_copies_committed_wal_not_uncommitted(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            self.fixture(p)
            db = p/'state/state.sqlite3'
            with contextlib.closing(sqlite3.connect(db)) as writer, open(p/'state/state.sqlite3.lock', 'rb+') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                writer.execute('PRAGMA journal_mode=WAL')
                writer.execute("INSERT INTO groups VALUES ('committed','')")
                writer.commit()
                writer.execute("INSERT INTO groups VALUES ('uncommitted','')")
                self.assertTrue(pathlib.Path(str(db)+'-wal').exists())
                b = io.BytesIO()
                m.pack(b, p/'state', p/'config', online=True)
                b.seek(0)
                dest = p/'stage'
                dest.mkdir()
                m.unpack(b, dest)
                with contextlib.closing(sqlite3.connect(dest/'state/state.sqlite3')) as c:
                    self.assertEqual(c.execute('SELECT name FROM groups').fetchall(), [('committed',)])
                writer.rollback()

    def test_postgres_archive_and_restore_command_contract(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            self.fixture(p)
            (p/'state/state.sqlite3').unlink()
            (p/'state/state.sqlite3.relational-installation').write_text('{"version":1,"driver":"postgres","instance":"fixture"}')
            commands = []
            def run(args, env, **kw):
                commands.append(args)
                if args[0] == 'pg_dump':
                    kw['stdout'].write(b'PGDMPfixture')
                return subprocess.CompletedProcess(args, 0, stdout=b'0' if b'pg_class' in kw.get('input', b'') else b't')
            with mock.patch.object(m, 'pg_environment', side_effect=lambda _: contextlib.nullcontext({})), mock.patch.object(m, 'pg_run', side_effect=run):
                b = io.BytesIO()
                m.pack(b, p/'state', p/'config', online=True)
                b.seek(0)
                stage = p/'stage'
                stage.mkdir()
                m.unpack(b, stage)
                self.assertFalse((stage/'state/state.sqlite3').exists())
                self.assertEqual((stage/m.PG_DUMP_MEMBER).read_bytes(), b'PGDMPfixture')
                m.restore_postgres(stage, p/'unused-dsn')
                restore = [c for c in commands if c[0]=='pg_restore' and '--single-transaction' in c]
                self.assertEqual(len(restore), 1)
                self.assertIn('--exit-on-error', restore[0])
                self.assertNotIn('--clean', restore[0])
                with mock.patch.object(m, 'pg_run', return_value=subprocess.CompletedProcess([],0,stdout=b'1')) as rejected:
                    with self.assertRaisesRegex(ValueError, 'not empty'):
                        m.restore_postgres(stage,p/'unused-dsn')
                    self.assertEqual(rejected.call_count,1)

    def test_snapshot_rejects_invalid_audit_cursor(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            self.fixture(p)
            with contextlib.closing(sqlite3.connect(p/'state/state.sqlite3')) as db:
                db.execute('UPDATE audit_cursor SET last_id=1')
                db.commit()
            with self.assertRaisesRegex(ValueError, 'audit cursor'):
                m.pack(io.BytesIO(), p/'state', p/'config')

    def test_snapshot_rejects_changed_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            self.fixture(p)
            original = m.sqlite_snapshot
            def snapshot(src, dest):
                original(src, dest)
                (p/'config/control.env').write_text('changed')
            with mock.patch.object(m, 'sqlite_snapshot', side_effect=snapshot):
                with self.assertRaisesRegex(ValueError, 'metadata changed'):
                    m.pack(io.BytesIO(),p/'state',p/'config',online=True)

    def test_failed_snapshot_is_never_published(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            self.fixture(p)
            target = p/'backup.gpg'
            process = mock.Mock()
            process.stdin = io.BytesIO()
            process.wait.return_value = 1
            with mock.patch.object(m, 'cipher', return_value=contextlib.nullcontext(process)):
                with self.assertRaisesRegex(ValueError, 'Encryption failed'):
                    m.backup(target, 'test-only-long-passphrase', p/'state', p/'config')
            self.assertFalse(target.exists())
            self.assertEqual(list(p.glob('.tunnelbun-backup-*')), [])

    @unittest.skipUnless(shutil.which('gpg'), 'gpg unavailable')
    def test_encryption_integrity_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            self.fixture(p)
            a = p/'backup.gpg'
            pw = 'test-only-long-passphrase'
            m.backup(a, pw, p/'state', p/'config')
            self.assertEqual(a.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                m.backup(a, pw, p/'state', p/'config')
            m.restore(a, pw, p/'restored')
            self.assertEqual((p/'restored/state/state.sqlite3').read_bytes(),
                             (p/'state/state.sqlite3').read_bytes())
            broken = p/'broken.gpg'
            broken.write_bytes(a.read_bytes()[:-12])
            with self.assertRaises((ValueError, tarfile.TarError, EOFError)):
                m.restore(broken, pw, p/'bad')
            self.assertFalse((p/'bad').exists())
            self.assertFalse(list(p.glob('.restore-*')))


if __name__ == '__main__':
    unittest.main()
