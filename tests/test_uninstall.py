"""Unprivileged regression tests; no real systemd, firewall, or host deletion."""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('uninstall', Path(
    __file__).resolve().parents[1] / 'deploy/uninstall.py')
u = importlib.util.module_from_spec(spec)
spec.loader.exec_module(u)


class ResetTests(unittest.TestCase):
    def test_firewall_scope(self):
        self.assertTrue(u.mesh_table('inet', 'tunnelbun_0123456789abcdef'))
        self.assertTrue(u.mesh_table('inet', 'tunnelbun_lease_0123456789abcdef'))
        self.assertTrue(u.mesh_table('inet', 'tunnelbun_forward'))
        self.assertTrue(u.mesh_table('ip', 'tunnelbun_nat'))
        for family, name in [('inet', 'filter'), ('ip', 'nat'), ('inet', 'tunnelbun_custom'), ('ip6', 'tunnelbun_0123456789abcdef'), ('inet', 'tunnelbun_0123456789abcdef_extra')]:
            self.assertFalse(u.mesh_table(family, name))

    def test_interface_scope(self):
        for link in [{'ifname': 'bun0', 'linkinfo': {'info_kind': 'wireguard'}},
                     {'ifname': 'docker0', 'ifalias': 'tunnelbun:x',
                         'linkinfo': {'info_kind': 'bridge'}},
                     {'ifname': 'wg0', 'ifalias': 'other:x', 'linkinfo': {'info_kind': 'wireguard'}}]:
            self.assertFalse(u.mesh_link(link))
        self.assertTrue(u.mesh_link(
            {'ifname': 'bun0', 'ifalias': 'tunnelbun:x', 'linkinfo': {'info_kind': 'wireguard'}}))

    def test_remove_symlink_not_target_and_idempotence(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            target = root / 'unrelated'
            target.mkdir()
            (target / 'keep').write_text('keep')
            link = root / 'data'
            link.symlink_to(target, target_is_directory=True)
            u.remove_path(link)
            u.remove_path(link)
            self.assertTrue((target / 'keep').exists())
            self.assertFalse(link.is_symlink())
            owned = root / 'owned'
            owned.mkdir()
            (owned / 'state').write_text('delete')
            u.remove_path(owned)
            u.remove_path(owned)
            self.assertFalse(owned.exists())

    def test_reset_order_and_scoped_commands(self):
        calls = []
        links = [{'ifname': 'bun0', 'ifalias': 'tunnelbun:x', 'linkinfo': {'info_kind': 'wireguard'}},
                 {'ifname': 'wg0', 'linkinfo': {'info_kind': 'wireguard'}}]
        tables = {'nftables': [{'table': {'family': 'inet', 'name': 'tunnelbun_0123456789abcdef'}},
                               {'table': {'family': 'inet', 'name': 'filter'}}]}

        def run(*args, **kwargs):
            calls.append(args)
            out = ''
            if args[:2] == ('systemctl', 'show'):
                out = 'loaded\n'
            elif args[:2] == ('ip', '-j'):
                out = json.dumps(links)
            elif args[:2] == ('nft', '-j'):
                out = json.dumps(tables)
            return subprocess.CompletedProcess(args, 0, out, '')
        with patch.object(u, 'run', side_effect=run), patch.object(u.Path, 'is_dir', return_value=True), \
                patch.object(u, 'stop_manual', side_effect=lambda: calls.append(('stop-manual',))), \
                patch.object(u, 'owned_processes', return_value=[]), patch.object(u.shutil, 'which', return_value='/usr/bin/mock'), \
                patch.object(u, 'clean_trust'), patch.object(u, 'clean_account'), patch.object(u, 'unit_paths', return_value=[]), \
                patch.object(u, 'remove_path', side_effect=lambda p: calls.append(('remove', str(p)))):
            u.reset(Path('/checkout'))
        self.assertLess(calls.index(('systemctl', 'stop', 'tunnelbun-dns-refresh.timer')),
                        calls.index(('systemctl', 'stop', 'tunnelbunctl.service')))
        self.assertLess(calls.index(('stop-manual',)),
                        calls.index(('ip', 'link', 'delete', 'dev', 'bun0')))
        self.assertNotIn(('ip', 'link', 'delete', 'dev', 'wg0'), calls)
        self.assertIn(('nft', 'delete', 'table', 'inet',
                      'tunnelbun_0123456789abcdef'), calls)
        self.assertNotIn(('nft', 'delete', 'table', 'inet', 'filter'), calls)
        self.assertIn(('remove', '/var/lib/tunnelbun-agent'), calls)
        self.assertIn(('remove', '/checkout/data'), calls)
        self.assertFalse(
            any(c[0] in ('sysctl', 'apt', 'apt-get') for c in calls))

    def test_local_gpu_cleanup_scope(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            (home / '.kube').mkdir()
            (home / '.config/tunnelbun').mkdir(parents=True)
            owned = home / '.kube/tunnelbun-tunnelbun-gpu.config'
            owned.touch()
            receipt = owned.with_suffix('.owned')
            receipt.write_text('a'*64+'\n')
            receipt.chmod(0o600)
            recovered = home / '.kube/tunnelbun-recovered.config'
            recovered.touch()
            ordinary = home / '.kube/config'
            ordinary.touch()
            user = SimpleNamespace(pw_dir=d, pw_name='tester', pw_uid=owned.stat().st_uid)
            calls = []
            def run(*args, **kwargs):
                calls.append(args)
                out = 'a'*64 if 'docker' in args else '{"contexts":[{"name":"tunnelbun-gpu"}]}'
                return subprocess.CompletedProcess(args, 0, out, '')
            with patch.dict(u.os.environ, {'SUDO_UID':'1234'}), patch.object(u.pwd, 'getpwuid', return_value=user), patch.object(u, 'run', side_effect=run), patch.object(u, 'remove_path') as remove:
                u.clean_local_clusters(Path('/checkout'))
            self.assertTrue(any(c[-4:] == ('minikube','delete','-p','tunnelbun-gpu') for c in calls))
            self.assertFalse(any('kind-ingest-dev' in c for c in calls))
            remove.assert_any_call(owned)
            remove.assert_any_call(receipt)
            self.assertNotIn(recovered, [c.args[0] for c in remove.call_args_list])
            self.assertFalse(any('recovered' in c for c in calls))
            remove.assert_any_call(home / '.config/tunnelbun')

    def test_reset_refuses_active_local_assistant(self):
        import os
        if os.getuid() == 0:
            self.skipTest('requires management UID')
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            repo = root / 'repo'
            repo.mkdir()
            proc = root / 'proc'
            proc.mkdir()
            running = proc / '123'
            running.mkdir()
            (running/'cwd').symlink_to(repo)
            (running/'cmdline').write_bytes(b'python3\0deploy/provision-local.py\0')
            with patch.dict(u.os.environ, {'SUDO_UID':str(os.getuid())}):
                with self.assertRaisesRegex(RuntimeError, 'setup is still active'):
                    u.guard_local_setup(repo, proc)
                (running/'cmdline').write_bytes(b'python3\0unrelated/provision-local.py\0')
                u.guard_local_setup(repo, proc)

    def test_agent_namespace_guard(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / '.lock').touch()
            u.guard_agent_namespaces(root)
            (root / 'bunagent-research').write_text('1000')
            with self.assertRaisesRegex(RuntimeError, 'agent-vpn remove'):
                u.guard_agent_namespaces(root)

    def test_stop_failure_preserves_state(self):
        def run(*args, **kwargs):
            if args[:2] == ('systemctl', 'stop'):
                raise RuntimeError('stop failed')
            return subprocess.CompletedProcess(args, 0, 'loaded\n', '')
        with patch.object(u, 'run', side_effect=run), patch.object(u.Path, 'is_dir', return_value=True), patch.object(u, 'remove_path') as remove:
            with self.assertRaises(RuntimeError):
                u.reset(Path('/checkout'))
            remove.assert_not_called()


if __name__ == '__main__':
    unittest.main()
