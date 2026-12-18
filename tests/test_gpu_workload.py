import importlib.util
import ipaddress
import pathlib
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('agent_vpn', pathlib.Path(__file__).resolve().parents[1] / 'cmd/tunnelbunctl/agent_vpn.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
UUID = 'GPU-12345678-1234-1234-1234-123456789abc'

class GPUWorkloadTests(unittest.TestCase):
    def test_limits_and_gpu_unit(self):
        p = m.parse_deployment(['--gpu', UUID, '--cpu-percent', '400', '--memory-mib', '8192', '--tasks-max', '128', '--', '/opt/vllm/bin/vllm'], [])
        p['gpu_nodes'] = {'/dev/nvidia2': [195, 2], '/dev/nvidiactl': [195, 255], '/dev/nvidia-uvm': [509, 0]}
        unit = m.managed_units('gpu-test', policy=p)[3]
        for expected in ['PrivateDevices=yes', 'DevicePolicy=closed', 'DeviceAllow=/dev/nvidia2 rw', 'BindPaths=/dev/nvidia2', 'CPUQuota=400%', 'MemoryMax=8192M', 'TasksMax=128', 'NetworkNamespacePath=/run/netns/bunagent-gpu-test']:
            self.assertIn(expected, unit)
        self.assertNotIn('DeviceAllow=/dev/nvidia0', unit)
        self.assertNotIn('DeviceAllow=char-', unit)

    def test_cpu_default(self):
        unit = m.managed_units('cpu-test')[3]
        self.assertIn('PrivateDevices=yes', unit)
        self.assertNotIn('DeviceAllow=', unit)

    def test_reject_invalid(self):
        for flags in [['--gpu', '0'], ['--gpu', UUID, '--gpu', UUID], ['--memory-mib', '0'], ['--cpu-percent', '100\nPrivateDevices=no'], ['--tasks-max', '999999']]:
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                m.parse_deployment(flags + ['--', '/usr/bin/true'], [])

    def test_missing_gpu(self):
        with patch.object(m, 'gpu_inventory', return_value=[]), self.assertRaises(ValueError):
            m.gpu_nodes(UUID)

    def test_unexpected_visibility(self):
        with patch.object(m.Path, 'glob', return_value=[pathlib.Path('/dev/nvidia0')]), self.assertRaises(ValueError):
            m.verify_worker_gpu({})
