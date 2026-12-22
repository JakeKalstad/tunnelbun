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
                patch.object(u, 'clean_trust'), patch.object(u, 'clean_account'), patch.object(u, 'audit_reset'), patch.object(u, 'audit_local'), patch.object(u, 'unit_paths', return_value=[]), \
                patch.object(u, 'guard_agent_namespaces'), patch.object(u, 'guard_local_setup'), \
                patch.object(u, 'cluster_units', return_value=()), patch.object(u, 'clean_local_clusters'), \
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
            owned.chmod(0o600)
            receipt = owned.with_suffix('.owned')
            receipt.write_text('a'*64+'\n')
            receipt.chmod(0o600)
            recovered = home / '.kube/tunnelbun-recovered.config'
            recovered.touch()
            recovered.chmod(0o600)
            ordinary = home / '.kube/config'
            ordinary.touch()
            user = SimpleNamespace(pw_dir=d, pw_name='tester', pw_uid=owned.stat().st_uid)
            calls = []
            proc = home / 'fixture-proc'
            proc.mkdir()
            def run(*args, **kwargs):
                calls.append(args)
                deleted = any(c[-4:] == ('minikube','delete','-p','tunnelbun-gpu') for c in calls)
                if 'ps' in args:
                    out = 'recovered\n' + ('' if deleted else 'tunnelbun-gpu\n')
                elif 'profile' in args:
                    out = '{"valid": [], "invalid": []}'
                else:
                    out = 'a'*64 if 'inspect' in args else ''
                return subprocess.CompletedProcess(args, 0, out, '')
            with patch.dict(u.os.environ, {'SUDO_UID':'1234'}), patch.object(u.pwd, 'getpwuid', return_value=user), patch.object(u, 'run', side_effect=run), patch.object(u, 'remove_path') as remove:
                with self.assertRaisesRegex(RuntimeError, 'ownership receipt missing'):
                    u.clean_local_clusters(Path('/checkout'), proc=proc)
            self.assertTrue(any(c[-4:] == ('minikube','delete','-p','tunnelbun-gpu') for c in calls))
            self.assertFalse(any('kind-ingest-dev' in c for c in calls))
            remove.assert_any_call(owned)
            remove.assert_any_call(receipt)
            self.assertNotIn(recovered, [c.args[0] for c in remove.call_args_list])
            self.assertFalse(any(c[-4:] == ('minikube','delete','-p','recovered') for c in calls))
            self.assertNotIn(home / '.config/tunnelbun', [c.args[0] for c in remove.call_args_list])

    def test_orphan_config_cleanup_without_receipt(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            (home/'.kube').mkdir()
            config = home/'.kube/tunnelbun-tunnelbun-gpu.config'
            config.write_text('stale')
            config.chmod(0o600)
            user = SimpleNamespace(pw_dir=d, pw_name='tester', pw_uid=config.stat().st_uid)
            def run(*args, **kwargs):
                if 'profile' in args:
                    return subprocess.CompletedProcess(args, 1, '', 'MK_USAGE_NO_PROFILE')
                return subprocess.CompletedProcess(args, 0, 'unrelated\n', '')
            with patch.dict(u.os.environ, {'SUDO_UID':'1234'}), patch.object(u.pwd,'getpwuid',return_value=user), patch.object(u,'run',side_effect=run), patch.object(u,'stop_local_forwards'):
                u.clean_local_clusters(Path('/checkout'), clusters_only=True)
                self.assertFalse(config.exists())
                u.clean_local_clusters(Path('/checkout'), clusters_only=True)

    def test_failed_inventory_is_not_absence(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(RuntimeError, 'Docker inventory'):
                u.local_cluster_state.absent('tunnelbun-gpu', Path(d), lambda *args: subprocess.CompletedProcess(args, 1, '', 'permission denied'))
            p = Path(d)/'.minikube/profiles/tunnelbun-gpu'
            p.mkdir(parents=True)
            self.assertFalse(u.local_cluster_state.absent('tunnelbun-gpu', Path(d), lambda *args: self.fail('must preserve saved profile')))

    def test_forward_scope(self):
        args = ['kubectl', '--context', 'tunnelbun-gpu', '-n', 'ai-tqg28c', 'port-forward', '--address', '127.0.0.1', 'pod/tunnelbun-zdr-session-abc12', '8787:8787']
        env = {'KUBECONFIG': '/home/user/.kube/tunnelbun-tunnelbun-gpu.config'}
        configs = {(env['KUBECONFIG'], 'tunnelbun-gpu')}
        self.assertTrue(u.owned_forward(args, env, configs))
        self.assertFalse(u.owned_forward(args, {}, configs))
        for index, value in [(2, 'other'), (4, 'default'), (7, '0.0.0.0'), (8, 'pod/other'), (9, '8080:8080')]:
            changed = args.copy()
            changed[index] = value
            self.assertFalse(u.owned_forward(changed, env, configs))

    def test_forward_inspects_only_candidate_environments(self):
        import os
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            (home/'.kube').mkdir()
            cfg = home/'.kube/tunnelbun-tunnelbun-gpu.config'
            cfg.touch()
            proc = home/'proc'
            proc.mkdir()
            process = proc/'123'
            process.mkdir()
            cmdline = process/'cmdline'
            cmdline.write_bytes(b'private-app\0')
            original_read = Path.read_bytes

            def read_bytes(path):
                if path == process/'environ':
                    raise PermissionError('protected process')
                return original_read(path)

            with patch.object(u.Path, 'read_bytes', read_bytes), \
                    patch.object(u.os, 'pidfd_open', return_value=42), \
                    patch.object(u.os, 'close') as close, \
                    patch.object(u.signal, 'pidfd_send_signal') as send:
                u.stop_local_forwards(home, os.getuid(), proc)
                send.assert_not_called()
                close.assert_called_once_with(42)
                args = ['kubectl', '--context', 'tunnelbun-gpu', '-n', 'ai-abc',
                        'port-forward', '--address', '127.0.0.1',
                        'pod/tunnelbun-zdr-session-abc', '8787:8787']
                cmdline.write_bytes(b'\0'.join(os.fsencode(a) for a in args)+b'\0')
                with self.assertRaisesRegex(RuntimeError, 'Cannot verify ownership'):
                    u.stop_local_forwards(home, os.getuid(), proc)
                send.assert_not_called()

    def test_agent_namespace_guard_fails_closed_on_unreadable_state(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            with patch.object(u.Path, 'iterdir', side_effect=PermissionError('denied')):
                with self.assertRaisesRegex(RuntimeError, 'Cannot inspect agent VPN profiles'):
                    u.guard_agent_namespaces(root)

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

    def test_k3d_guard_preserves_legacy_cluster(self):
        with patch.object(u, 'run', return_value=subprocess.CompletedProcess([], 0, 'k3d-demo-server-0\n', '')):
            with self.assertRaisesRegex(RuntimeError, 'explicit local removal'):
                u.guard_k3d_clusters(('tunnelbun-k3d-demo.service',))
            u.guard_k3d_clusters(('tunnelbun-k3d-other.service',))

    def test_audit_detects_remaining_file(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            (repo/'data').mkdir()
            def run(*args, **kwargs):
                return subprocess.CompletedProcess(args, 0, '[]', '')
            with patch.object(u, 'FILES', ()), patch.object(u, 'DIRS', ()), patch.object(u, 'owned_processes', return_value=[]), patch.object(u, 'shutil') as sh, patch.object(u, 'run', side_effect=run):
                sh.which.return_value = None
                with self.assertRaisesRegex(RuntimeError, 'Residual Tunnelbun artifacts'):
                    u.audit_reset(repo, ())
                (repo/'data').rmdir()
                u.audit_reset(repo, ())

    def test_local_audit_is_read_only(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            (home/'.kube').mkdir()
            cfg = home/'.kube/tunnelbun-demo.config'
            cfg.write_text('stale')
            with patch.dict(u.os.environ, {'SUDO_UID':'1234'}), patch.object(u.pwd, 'getpwuid', return_value=SimpleNamespace(pw_dir=d)):
                with self.assertRaisesRegex(RuntimeError, 'Residual local artifacts'):
                    u.audit_local()
                self.assertTrue(cfg.exists())
                cfg.unlink()
                u.audit_local()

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
        with patch.object(u, 'run', side_effect=run), patch.object(u.Path, 'is_dir', return_value=True), \
                patch.object(u, 'guard_agent_namespaces'), patch.object(u, 'guard_local_setup'), \
                patch.object(u, 'cluster_units', return_value=()), patch.object(u, 'remove_path') as remove:
            with self.assertRaisesRegex(RuntimeError, 'stop failed'):
                u.reset(Path('/checkout'))
            remove.assert_not_called()


if __name__ == '__main__':
    unittest.main()
