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
