import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location('scheduled_backup', Path(__file__).resolve().parents[1] / 'deploy/scheduled-backup.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class RetentionTests(unittest.TestCase):
    @unittest.skipUnless(os.geteuid() == 0, 'root ownership required')
    def test_retention(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            files = [directory / f'tunnelbun-202612{i:02d}T030000000000Z.gpg' for i in range(1, 4)]
            for path in files:
                path.touch(mode=0o600)
            unrelated = directory / 'manual.gpg'
            unrelated.touch(mode=0o600)
            link = directory / 'tunnelbun-20261204T030000000000Z.gpg'
            link.symlink_to(unrelated)
            module.prune(directory, 2)
            self.assertFalse(files[0].exists())
            self.assertTrue(all(path.exists() for path in files[1:]))
            self.assertTrue(unrelated.exists())
            self.assertTrue(link.is_symlink())

    @unittest.skipUnless(os.geteuid() == 0, 'root ownership required')
    def test_failed_verification_keeps_previous_snapshots(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            password = directory/'password'
            password.write_text('long-enough-test-password')
            password.chmod(0o600)
            old = directory/'tunnelbun-20261201T030000000000Z.gpg'
            old.touch(mode=0o600)
            def create(target, *_args, **_kwargs):
                target.touch(mode=0o600)
            with mock.patch.object(module.backup, 'backup', side_effect=create), \
                 mock.patch.object(module.backup, 'restore', side_effect=ValueError('corrupted')), \
                 mock.patch.object(module, 'prune') as prune:
                with self.assertRaises(ValueError):
                    module.run(directory, password, keep=1, online=True)
                prune.assert_not_called()
            self.assertEqual(list(directory.glob('*.gpg')), [old])

    def test_invalid_retention(self):
        with self.assertRaises(ValueError):
            module.prune(Path('/nonexistent'), 0)
