import importlib.util
from pathlib import Path
import unittest
import tempfile
import stat
from types import SimpleNamespace
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('execution_host', Path(__file__).resolve().parents[1] / 'deploy/execution-host.py')
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)

class ExecutionHostTests(unittest.TestCase):
    @patch.object(host.subprocess, 'run')
    def test_reconcile(self, run):
        reports = [{'name': 'inference', 'generation': 'a'*32, 'state': 'inactive'}]
        host.reconcile(reports, [{'name': 'inference', 'generation': 'a'*32, 'desired': 'running'}])
        self.assertEqual(run.call_args.args[0], ['/usr/bin/systemctl', '--no-block', 'start', 'tunnelbun-agent-work-inference.service'])
        run.reset_mock()
        host.reconcile([{'name': 'inference', 'generation': 'a'*32, 'state': 'active'}], [{'name': 'inference', 'generation': 'a'*32, 'desired': 'running'}])
        run.assert_not_called()
    @patch.object(host.subprocess, 'run')
    def test_reject_entire_response(self, run):
        with self.assertRaises(ValueError):
            host.reconcile([{'name': 'inference', 'generation': 'a'*32, 'state': 'inactive'}], [{'name': 'inference', 'generation': 'a'*32, 'desired': 'running'}, {'name': 'sshd', 'generation': 'a'*32, 'desired': 'stopped'}])
        run.assert_not_called()
    def test_config(self):
        config = dict(url='https://controller.local', id='a'*43, token='b'*43, ca='/etc/ca.pem', workloads=['inference'])
        self.assertEqual(host.validate_config(config), config)
        for key, value in [('url','http://controller.local'), ('workloads',['../sshd']), ('workloads',['inference','inference'])]:
            with self.assertRaises(ValueError):
                host.validate_config(dict(config, **{key:value}))
    def test_retiring_workload_never_inspected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp); directory=base/'bunagent-test'; directory.mkdir()
            (directory/'retiring').write_text('1')
            with patch.object(host,'BASE',base), patch.object(host.Path,'lstat',return_value=SimpleNamespace(st_mode=stat.S_IFDIR|0o700,st_uid=0)), patch.object(host,'private_json') as read:
                with self.assertRaisesRegex(ValueError,'retired|retiring'):
                    host.inspect('test')
                read.assert_not_called()

    @patch.object(host.subprocess, 'run')
    def test_gpu_metrics(self, run):
        run.return_value.stdout = 'GPU-abcdef01-2345-6789-abcd-ef0123456789, 4096, 8192, 45\n'
        got = host.gpu_metrics()
        self.assertEqual(next(iter(got.values())), {'available': True, 'used_mib': 4096, 'total_mib': 8192, 'utilization': 45})
        run.return_value.stdout = 'GPU-abcdef01-2345-6789-abcd-ef0123456789, N/A, 8192, N/A\nGPU-12345678-1234-1234-1234-123456789abc, 1, 8192, 3\n'
        self.assertEqual(len(host.gpu_metrics()),1)
        run.return_value.stdout = 'invalid, data'
        self.assertEqual(host.gpu_metrics(), {})

    @patch.object(host.subprocess, 'run')
    def test_stop_disables_boot_even_if_inactive(self, run):
        reports = [{'name':'inference','generation':'a'*32,'state':'inactive','boot_state':'enabled'}]
        host.reconcile(reports, [{'name':'inference','generation':'a'*32,'desired':'stopped'}])
        self.assertEqual(run.call_args.args[0], ['/usr/bin/systemctl','--no-block','disable','--now','tunnelbun-agent-work-inference.service'])

    @patch.object(host.subprocess, 'run')
    def test_revoked_host_stops_only_approved_units(self, run):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'.lock').touch()
            with patch.object(host, 'BASE', root):
                host.stop_revoked(['inference','research'])
        self.assertEqual([c.args[0][-1] for c in run.call_args_list], ['tunnelbun-agent-work-inference.service','tunnelbun-agent-work-research.service'])
        self.assertTrue(all(c.args[0][2:4] == ['disable','--now'] for c in run.call_args_list))
