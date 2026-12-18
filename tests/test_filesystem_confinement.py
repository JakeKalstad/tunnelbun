import ctypes
import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = pathlib.Path(__file__).resolve().parents[1] / 'cmd/tunnelbunctl/agent_vpn.py'
spec = importlib.util.spec_from_file_location('agent_vpn', SOURCE)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class FilesystemConfinement(unittest.TestCase):
    def test_asset_scope(self):
        for path in ('/', '/opt', '/etc/shadow', '/opt/../etc', '/opt//model', '/opt/model/', '/opt/model\n'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                m.validate_read_path(path)
        self.assertEqual(m.parse_deployment(['--read-path', '/opt/models/model', '--', '/usr/bin/true'], [])['read_paths'], ['/opt/models/model'])

    def test_no_fallback(self):
        with patch.object(m.platform, 'machine', return_value='unsupported'):
            with self.assertRaises(ValueError):
                m.restrict_worker_filesystem({'command': ['/usr/bin/true']}, '/tmp')
        # A callable object supports ctypes-style restype assignment.
        class Syscall:
            def __call__(self, *args):
                ctypes.set_errno(38)
                return -1
        class Lib:
            syscall = Syscall()
        with patch.object(m.platform, 'machine', return_value='x86_64'), patch.object(m.ctypes, 'CDLL', return_value=Lib()):
            with self.assertRaises(OSError):
                m.restrict_worker_filesystem({'command': ['/usr/bin/true']}, '/tmp')

    def test_live_kernel(self):
        if m.platform.machine() not in ('x86_64', 'aarch64'):
            self.skipTest('Unsupported architecture')
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.syscall(444, 0, 0, 1) < 3:
            self.skipTest('Landlock ABI 3 not available in this environment')
        # /etc/hostname is usually readable, but deliberately not allowlisted.
        if not pathlib.Path('/etc/hostname').is_file():
            self.skipTest('No host hostname file')
        with tempfile.TemporaryDirectory() as home:
            code = '''
import importlib.util, pathlib, sys, os
spec=importlib.util.spec_from_file_location('agent_vpn',sys.argv[1]); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
m.restrict_worker_filesystem({'command':['/usr/bin/true']},sys.argv[2])
pathlib.Path(sys.argv[2], 'allowed').write_text('ok')
assert pathlib.Path(sys.argv[2], 'allowed').read_text() == 'ok'
try:
    pathlib.Path('/etc/hostname').read_text()
except PermissionError:
    pass
else:
    raise AssertionError('host file was readable')
os.execv('/usr/bin/true',['true'])
'''
            subprocess.run([sys.executable, '-I', '-c', code, str(SOURCE), home], check=True, timeout=20)


if __name__ == '__main__':
    unittest.main()
