"""Regression tests for fail-closed managed workload enforcement."""
import ctypes
import importlib.util
import json
import os
import pathlib
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

SOURCE = pathlib.Path(__file__).resolve().parents[1] / 'cmd/tunnelbunctl/agent_vpn.py'
spec = importlib.util.spec_from_file_location('agent_vpn', SOURCE)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
UUID = 'GPU-abcdef01-2345-6789-abcd-ef0123456789'
NODES = {'/dev/nvidia2': [195, 2], '/dev/nvidiactl': [195, 255], '/dev/nvidia-uvm': [509, 0]}


def policy(**changes):
    return dict({'gpu': UUID, 'gpu_nodes': NODES, 'gpu_groups': []}, **changes)


class HardeningTests(unittest.TestCase):
    def test_resource_bounds_and_defaults(self):
        p = m.parse_deployment(['--memory-mib', '128', '--', '/usr/bin/true'], [])
        limits = m.resource_limits(p['resources'])
        self.assertEqual(limits['--shm-mib'], 128)
        self.assertEqual(limits['--cpu-percent'], 400)
        for flags in (['--scratch-mib', '0'], ['--shm-mib', '4097'], ['--state-mib', '63'],
                      ['--memory-mib', '512', '--scratch-mib', '513'],
                      ['--ipc', 'private', '--ipc', 'strict']):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                m.parse_deployment(flags + ['--', '/usr/bin/true'], [])
        with self.assertRaises(ValueError):
            m.resource_limits({'--tasks-max': True})

    def test_runtime_environment(self):
        self.assertEqual(m.worker_environment({},'/state')['CUDA_VISIBLE_DEVICES'],'')
        env=m.worker_environment(policy(runtime='vllm'),'/state','/credentials')
        self.assertEqual(env['CUDA_VISIBLE_DEVICES'],UUID)
        self.assertEqual(env['VLLM_RPC_BASE_PATH'],m.SCRATCH_DIRS[0])
        self.assertEqual(env['VLLM_ENABLE_V1_MULTIPROCESSING'],'0')
        self.assertEqual(env['CREDENTIALS_DIRECTORY'],'/credentials')
        self.assertNotIn('VLLM_ENABLE_V1_MULTIPROCESSING',m.worker_environment(policy(runtime='vllm',ipc='private'),'/state'))

    def test_unit_policy(self):
        unit = m.managed_units('inference', policy=policy(ipc='private', gpu_groups=['video'], resources={
            '--memory-mib': 8192, '--scratch-mib': 512, '--shm-mib': 2048, '--state-mib': 4096}))[3]
        for value in ('SupplementaryGroups=video', 'RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX',
                      'StateDirectoryQuota=4096M', 'ExecStartPre=+/usr/local/bin/tunnelbunctl agent-vpn _verify-quota inference',
                      'TemporaryFileSystem=/tmp/tunnelbun-scratch:rw,nosuid,nodev,noexec,size=512M',
                      'TemporaryFileSystem=/dev/shm:rw,nosuid,nodev,noexec,size=2048M',
                      'MemorySwapMax=0', 'CPUQuota=400%', 'OOMPolicy=stop', 'KillMode=control-group'):
            self.assertIn(value, unit)
        strict = m.managed_units('cpu')[3]
        self.assertIn('RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK\n', strict)
        self.assertNotIn('StateDirectoryQuota=', strict)
        self.assertNotIn('SupplementaryGroups=', strict)

    def test_private_ipc_requires_abi9(self):
        for abi in (3, 5, 6, 8):
            with self.subTest(abi=abi), patch.object(m, 'landlock_abi', return_value=abi):
                m.require_confinement({'ipc': 'strict'})
                with self.assertRaises(ValueError):
                    m.require_confinement({'ipc': 'private'})
        with patch.object(m, 'landlock_abi', return_value=9):
            m.require_confinement({'ipc': 'private'})
        with patch.object(m, 'require_confinement'), patch.object(m.Path, 'read_text', return_value='cpu memory pids'), patch.object(m, 'systemd_version', return_value=257):
            with self.assertRaisesRegex(ValueError, '258'):
                m.require_host_support({'resources': {'--state-mib': 512}})

    def test_gpu_inventory_mig_and_case(self):
        rows = f'{UUID.upper()}, 2, 8192, [N/A], [N/A]\n'
        with patch.object(m, 'run', return_value=SimpleNamespace(stdout=rows.encode())):
            self.assertEqual(m.gpu_inventory(), [{'uuid': UUID, 'minor': 2, 'memory_mib': 8192, 'assignable': True}])
        with patch.object(m, 'run', return_value=SimpleNamespace(stdout=f'{UUID}, 2, 8192, Disabled, Enabled\n'.encode())):
            self.assertFalse(m.gpu_inventory()[0]['assignable'])
            with self.assertRaisesRegex(ValueError, 'MIG'):
                m.gpu_nodes(UUID)
        with patch.object(m, 'run', return_value=SimpleNamespace(stdout=(rows+rows).encode())):
            with self.assertRaisesRegex(ValueError, 'Ambiguous'):
                m.gpu_inventory()

    def test_gpu_mapping_and_permissions(self):
        self.assertEqual(m.validate_gpu_policy(policy()), ['/dev/nvidia2'])
        for bad in ({**NODES, '/dev/nvidia0': [195, 0]},
                    {**NODES, '/dev/nvidia2': [195, 1]},
                    {**NODES, '/dev/nvidiactl': [195, 254]},
                    {**NODES, '/dev/nvidia-uvm': [195, 2]}):
            with self.subTest(nodes=bad), self.assertRaises(ValueError):
                m.validate_gpu_policy(policy(gpu_nodes=bad))
        def device(p):
            major, minor = NODES[str(p)]
            return SimpleNamespace(st_mode=stat.S_IFCHR | 0o660, st_uid=0, st_gid=44, st_rdev=os.makedev(major,minor))
        with patch.object(m.Path, 'lstat', device), patch.object(m.grp, 'getgrgid', return_value=SimpleNamespace(gr_name='video')):
            self.assertEqual(m.gpu_groups(NODES), ['video'])
        with patch.object(m.Path, 'lstat', device), patch.object(m.grp, 'getgrgid', return_value=SimpleNamespace(gr_name='docker')):
            with self.assertRaises(ValueError): m.gpu_groups(NODES)
        with patch.object(m.os, 'open', side_effect=PermissionError('cgroup denied open')):
            with self.assertRaises(PermissionError): m.verify_worker_gpu(NODES, check_visibility=False)
        with patch.object(m.os, 'open', side_effect=[10,11,12]) as opened, patch.object(m.os, 'fstat', side_effect=[device(pathlib.Path(x)) for x in NODES]), patch.object(m.os, 'close') as closed:
            m.verify_worker_gpu(NODES, check_visibility=False)
            self.assertEqual(opened.call_count,3)
            self.assertEqual(closed.call_count,3)

    def test_gpu_reservation_survives_stop_and_retirement(self):
        with tempfile.TemporaryDirectory() as d:
            base=pathlib.Path(d); other=base/'bunagent-old'; other.mkdir(); new=base/'bunagent-new'
            (other/'policy.json').write_text(json.dumps(policy()))
            (other/'retiring').write_text('1')
            with patch.object(m, 'private_directory'):
                for p in (policy(), policy(gpu=UUID.replace('abcdef01','12345678'))):
                    with self.assertRaisesRegex(ValueError, 'already reserved'):
                        m.reserve_gpu(base,new,p)
                m.reserve_gpu(base,other,policy())
                m.reserve_gpu(base,new,{'gpu':None})
                (other/'policy.json').unlink(); (other/'retiring').unlink(); other.rmdir()
                m.reserve_gpu(base,new,policy())

    def test_tmpfs_checks(self):
        path=m.SCRATCH_DIRS[0]
        mount=f'12 1 0:22 / {path} rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=16384k\n'
        good=SimpleNamespace(f_blocks=4096,f_frsize=4096,f_files=65536)
        with patch.object(m.Path, 'read_text', return_value=mount), patch.object(m.os, 'statvfs', return_value=good):
            m.verify_tmpfs(path,16)
        for entry in (mount.replace('noexec','exec'), mount.replace('tmpfs tmpfs','ext4 /dev/sda'), mount.replace(path,'/tmp')):
            with patch.object(m.Path, 'read_text', return_value=entry), self.assertRaises(ValueError):
                m.verify_tmpfs(path,16)
        for usage in (SimpleNamespace(f_blocks=4097,f_frsize=4096,f_files=65536), SimpleNamespace(f_blocks=4096,f_frsize=4096,f_files=65537)):
            with patch.object(m.Path, 'read_text', return_value=mount), patch.object(m.os, 'statvfs', return_value=usage), self.assertRaises(ValueError):
                m.verify_tmpfs(path,16)

    def test_namespace_identity(self):
        expected={'net':[1,2],'host_mnt':[1,3],'host_ipc':[1,4]}
        with patch.object(m,'namespace_identity',side_effect=[[1,2],[1,5],[1,6]]):
            m.verify_namespaces({'namespaces':expected})
        for values in ([[1,3]], [[1,2],[1,3]], [[1,2],[1,5],[1,4]]):
            with patch.object(m,'namespace_identity',side_effect=values), self.assertRaises(ValueError):
                m.verify_namespaces({'namespaces':expected})

    def test_cgroup_actual_limits(self):
        values={'cgroup':'0::/system.slice/tunnelbun-agent-work-test.service\n', 'cpu.max':'400000 100000',
                'memory.max':str(4096*1024*1024), 'pids.max':'512', 'memory.swap.max':'0'}
        with patch.object(m.Path,'read_text',lambda p:values[p.name]):
            m.verify_cgroup_limits(m.RESOURCE_DEFAULTS)
            for name,bad in (('cpu.max','max 100000'),('memory.max','max'),('pids.max','513'),('memory.swap.max','1')):
                old=values[name]; values[name]=bad
                with self.subTest(name=name), self.assertRaises(ValueError):
                    m.verify_cgroup_limits(m.RESOURCE_DEFAULTS)
                values[name]=old

    def test_project_quota_readback(self):
        def xattr(fd,request,attrs,mutate):
            struct.pack_into('=5I',attrs,0,0x200,0,0,123,0)
        class Syscall:
            def __init__(self,blocks): self.blocks=blocks; self.inodes=0; self.writes=0
            def __call__(self,n,fd,cmd,project,ptr):
                q=ptr._obj
                if cmd.value==0x80000802:
                    assert q.valid==4 and q.ihard==65536
                    self.inodes=q.ihard; self.writes+=1
                else:
                    q.bhard=self.blocks; q.ihard=self.inodes; q.valid=5
                return 0
        for blocks in (1024*64,0,1024*65):
            syscall=Syscall(blocks)
            with patch.object(m.os,'open',return_value=5), patch.object(m.os,'close'), patch.object(m.fcntl,'ioctl',side_effect=xattr), patch.object(m.ctypes,'CDLL',return_value=SimpleNamespace(syscall=syscall)):
                if blocks==1024*64:
                    m.verify_project_quota('/unused',64)
                    self.assertEqual(syscall.writes,1)
                else:
                    with self.assertRaises(ValueError): m.verify_project_quota('/unused',64)
                    self.assertEqual(syscall.writes,0)

    def test_quota_mutation_filter_live(self):
        if m.platform.machine() not in ('x86_64','aarch64'):
            self.skipTest('Unsupported architecture')
        code = '''
import importlib.util,fcntl,os,errno,ctypes,sys
s=importlib.util.spec_from_file_location('m',sys.argv[1]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)
try: m.restrict_quota_mutation()
except OSError as e:
    if e.errno in (errno.ENOSYS,errno.EACCES,errno.EPERM): sys.exit(77)
    raise
fd=os.open('/dev/null',os.O_RDONLY)
for req in (0x40086602,0x40046602,0x401c5820):
    try: fcntl.ioctl(fd,req,0)
    except OSError as e: assert e.errno==errno.EPERM,e
    else: raise AssertionError('quota mutation was not blocked')
try: fcntl.ioctl(fd,0x1234,0)
except OSError as e: assert e.errno==errno.ENOTTY,e
else: raise AssertionError('unexpected device ioctl result')
l=ctypes.CDLL(None,use_errno=True)
assert l.syscall(469,-100,0,0,0,0)==-1 and ctypes.get_errno()==errno.EPERM
os.close(fd)
'''
        result=subprocess.run([sys.executable,'-I','-B','-c',code,str(SOURCE)],timeout=20)
        if result.returncode==77: self.skipTest('Kernel seccomp filter unavailable')
        self.assertEqual(result.returncode,0)

    def test_private_ipc_live(self):
        try: abi=m.landlock_abi()
        except (OSError,ValueError): self.skipTest('Landlock unavailable')
        if abi<9: self.skipTest('Landlock ABI 9 unavailable')
        import socket
        with tempfile.TemporaryDirectory() as d, socket.socket(socket.AF_UNIX) as host, socket.socket(socket.AF_UNIX) as abstract:
            external=str(pathlib.Path(d)/'host.sock'); host.bind(external); host.listen()
            external_abstract='\0tunnelbun-test-'+os.urandom(8).hex(); abstract.bind(external_abstract); abstract.listen()
            code='''
import importlib.util,pathlib,socket,sys
s=importlib.util.spec_from_file_location('m',sys.argv[1]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)
m.restrict_worker_filesystem({'command':['/usr/bin/true'],'ipc':'private'},sys.argv[2])
for address in (sys.argv[3],bytes.fromhex(sys.argv[4])):
    with socket.socket(socket.AF_UNIX) as client:
        try: client.connect(address)
        except PermissionError: pass
        else: raise AssertionError('external socket was reachable')
with socket.socket(socket.AF_UNIX) as server, socket.socket(socket.AF_UNIX) as client:
    address=str(pathlib.Path(sys.argv[2])/'own.sock'); server.bind(address); server.listen(); client.connect(address)
    conn,_=server.accept(); conn.close()
'''
            subprocess.run([sys.executable,'-I','-B','-c',code,str(SOURCE),d,external,external_abstract.encode().hex()],check=True,timeout=20)


if __name__=='__main__': unittest.main()
