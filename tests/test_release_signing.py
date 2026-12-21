"""Release packaging and fail-closed gates (mock GPG; not a cryptographic test)."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FILES = ('tunnelbun', 'tunnelbunctl', 'tunnelbunctl-linux-amd64.tar.gz',
         'tunnelbunctl-linux-arm64.tar.gz')
FINGERPRINT = 'A' * 40


class ReleaseSigning(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.release = self.root / 'release'
        self.release.mkdir()
        for name in FILES:
            (self.release / name).write_text(name)
        self.key = self.root / 'key'
        self.key.write_text('fixture')
        fake = self.root / 'gpg'
        fake.write_text('''#!/usr/bin/env python3
import os, pathlib, sys
args=sys.argv[1:]
if '--detach-sign' in args:
    if os.getenv('GPG_FAIL'): sys.exit(1)
    pathlib.Path(args[args.index('--output')+1]).write_text('fixture')
elif '--verify' in args:
    print('[GNUPG:] VALIDSIG '+os.getenv('GPG_SIGNER','A'*40)+' 0 0 0 0 0 0 0 0 '+os.getenv('GPG_SIGNER','A'*40))
elif '--import' not in args:
    sys.exit(1)
''')
        fake.chmod(0o755)
        self.env = dict(os.environ, PATH=str(self.root) + ':' + os.environ['PATH'])

    def run_script(self, script, *args, **env):
        return subprocess.run([str(ROOT / 'deploy' / script), str(self.release), *args],
                              env=dict(self.env, **env), capture_output=True)

    def sign(self, **env):
        return self.run_script('sign-release.sh', FINGERPRINT, **env)

    def verify(self, **env):
        return self.run_script('verify-release.sh', str(self.key), FINGERPRINT, **env)

    def test_failure_does_not_publish(self):
        self.assertNotEqual(self.sign(GPG_FAIL='1').returncode, 0)
        self.assertFalse((self.release / 'SHA256SUMS').exists())
        self.assertFalse((self.release / 'SHA256SUMS.asc').exists())

    def test_sign_existing_candidate_and_refuse_tampering(self):
        manifest = self.release / 'SHA256SUMS'
        manifest.write_text(''.join(hashlib.sha256((self.release / f).read_bytes()).hexdigest()
                                    + '  ' + f + '\n' for f in FILES))
        self.assertEqual(self.sign().returncode, 0)
        self.assertEqual(self.verify().returncode, 0)
        self.assertNotEqual(self.verify(GPG_SIGNER='B'*40).returncode, 0)
        (self.release / FILES[0]).write_text('tampered')
        self.assertNotEqual(self.verify().returncode, 0)
        self.assertNotEqual(self.sign().returncode, 0)

    def test_unexpected_manifest_path(self):
        self.assertEqual(self.sign().returncode, 0)
        with (self.release / 'SHA256SUMS').open('a') as f:
            f.write('0'*64 + '  ../outside\n')
        self.assertNotEqual(self.verify().returncode, 0)


if __name__ == '__main__':
    unittest.main()
