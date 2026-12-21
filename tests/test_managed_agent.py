import importlib.util
import pathlib
import unittest
import ipaddress
import tempfile
import os
from unittest import mock
p = pathlib.Path(__file__).resolve().parents[1]/'cmd/tunnelbunctl/agent_vpn.py'
s = importlib.util.spec_from_file_location('agent_vpn', p)
m = importlib.util.module_from_spec(s)
s.loader.exec_module(m)


class TestManagedAgent(unittest.TestCase):
    routes = list(map(ipaddress.ip_network, ['10.203.2.0/24', 'fd79::/64']))
    dns = list(map(ipaddress.ip_address, ['10.203.2.1', 'fd79::1']))

    def test_firewall_installed_before_link_up(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)/'bunagent-test'
            calls = []
            def record(*args, **kwargs):
                calls.append(args)
            with mock.patch.object(m, 'profile', return_value=([], self.routes, self.dns, 'test')), \
                 mock.patch.object(m, 'private_directory'), mock.patch.object(m, 'run', side_effect=record), \
                 mock.patch.object(m, 'install_policy', side_effect=lambda *a: calls.append(('firewall',))), \
                 mock.patch.object(m, 'validate_topology'):
                m.create_namespace('bunagent-test', root, b'', {})
            self.assertLess(calls.index(('firewall',)), calls.index(('ip','-n','bunagent-test','link','set','wg0','up')))
            self.assertIn('ExecStartPre=+/usr/local/bin/tunnelbunctl agent-vpn _verify-network test', m.managed_units('test')[3])

    def test_runtime_preflight(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(ValueError, 'Runtime does not exist'):
                m.main(['check-runtime', d+'/missing'])
        with self.assertRaisesRegex(ValueError, 'canonical absolute'):
            m.main(['check-runtime', 'hermes'])

    def test_zdr_policy(self):
        p = m.parse_deployment(['--runtime','custom','--retention','zdr','--','/usr/bin/true'],self.routes)
        self.assertEqual(p['retention'],'zdr')
        unit=m.managed_units('zdr-agent',policy=p)[3]
        self.assertNotIn('StateDirectory=',unit)
        self.assertIn('WorkingDirectory=/tmp/tunnelbun-scratch',unit)
        self.assertIn('StandardOutput=null',unit)
        self.assertIn('StandardError=null',unit)
        self.assertIn('MemorySwapMax=0',unit)
        env=m.worker_environment(p,'/tmp/tunnelbun-scratch/home')
        self.assertEqual(env['HF_HUB_OFFLINE'],'1')
        self.assertEqual(env['DO_NOT_TRACK'],'1')
        with self.assertRaises(ValueError):
            m.parse_deployment(['--retention','zdr','--state-mib','100','--','/usr/bin/true'],self.routes)
        with self.assertRaises(ValueError):
            m.parse_deployment(['--retention','other','--','/usr/bin/true'],self.routes)

    def test_strict_zdr_inference(self):
        args=['--runtime','vllm','--retention','zdr','--allow','10.203.2.3/32','--listen','8000','--read-path','/opt/model','--','/opt/vllm/venv/bin/vllm','serve','/opt/model','--served-model-name','Qwen/test','--host','0.0.0.0','--port','8000','--max-model-len','4096','--load-format','safetensors','--disable-log-requests','--disable-log-stats','--disable-uvicorn-access-log','--no-enable-prefix-caching']
        p=m.parse_deployment(args,self.routes)
        rules=m.policy_rules(p,self.routes,self.dns)
        self.assertIn('ip saddr 10.203.2.3/32 tcp dport 8000 accept',rules)
        self.assertNotIn('daddr 10.203.2.3/32 accept',rules)
        self.assertNotIn('dport 53',rules)
        for flag in m.ZDR_VLLM_FLAGS:
            with self.assertRaises(ValueError): m.parse_deployment([x for x in args if x!=flag],self.routes)
        with self.assertRaises(ValueError): m.parse_deployment(args+['--trust-remote-code'],self.routes)
        with self.assertRaises(ValueError): m.parse_deployment(['--runtime','pipkin','--retention','zdr','--','/usr/bin/pipkin'],self.routes)
        # Saved policy is revalidated when restoring firewall rules.
        p['command'].append('--kv-transfer-config')
        with self.assertRaises(ValueError): m.policy_rules(p,self.routes,self.dns)

    def test_zdr_firewall_verification(self):
        def match(left,right,op='=='):
            return {'match':{'op':op,'left':left,'right':right}}
        def meta(k,v): return match({'meta':{'key':k}},v)
        def base(key):
            return [[meta(key,'lo'),{'accept':None}],
                    [meta(key,'wg0'),match({'ct':{'key':'state'}},['established','related'],'in'),{'accept':None}]]
        raw=[{'chain':{'name':n,'hook':n,'policy':'drop','type':'filter'}} for n in ('input','output','forward')]
        rs=base('iifname')+[[meta('iifname','wg0'),match({'payload':{'protocol':'ip','field':'saddr'}},'10.203.2.3'),match({'payload':{'protocol':'tcp','field':'dport'}},8000),{'accept':None}]]
        raw += [{'rule':{'chain':n,'expr':r}} for n,rows in [('input',rs),('output',base('oifname'))] for r in rows]
        m.verify_zdr_inference_firewall({'nftables':raw},{'allow':['10.203.2.3/32']})
        raw.append({'rule':{'chain':'output','expr':[{'accept':None}]}})
        with self.assertRaises(ValueError): m.verify_zdr_inference_firewall({'nftables':raw},{'allow':['10.203.2.3/32']})

    def test_default_deny(self):
        p = m.parse_deployment(['--', '/usr/bin/true'], self.routes)
        r = m.policy_rules(p, self.routes, self.dns)
        self.assertEqual(r.count('policy drop;'), 3)
        self.assertIn('ip daddr 10.203.2.1 udp dport 53 accept', r)
        self.assertNotIn('ip daddr 10.203.2.0/24 accept', r)

    def test_explicit_peers(self):
        p = m.parse_deployment(['--allow', '10.203.2.3/32', '--allow', 'fd79::2/128',
                               '--listen', '8000', '--', '/opt/venv/bin/vllm', 'serve', 'model'], self.routes)
        r = m.policy_rules(p, self.routes, self.dns)
        self.assertIn('ip saddr 10.203.2.3/32 tcp dport 8000 accept', r)
        self.assertIn('ip6 daddr fd79::2/128 accept', r)

    def test_reject_policy(self):
        for a in [['--allow', '0.0.0.0/0'], ['--allow', '192.168.0.0/24'], ['--listen', '8000'], ['--allow', '10.203.2.3/32', '--listen', '65536'], ['--allow', '10.203.2.3/32;evil']]:
            with self.assertRaises(ValueError):
                m.parse_deployment(a+['--', '/usr/bin/true'], self.routes)
        with self.assertRaises(ValueError):
            m.parse_deployment(['--', 'hermes'], self.routes)

    def test_units(self):
        n, w, a, b = m.managed_units('test-agent')
        for directive in ['DynamicUser=yes', 'NetworkNamespacePath=/run/netns/bunagent-test-agent', 'NoNewPrivileges=yes', 'CapabilityBoundingSet=', 'ProtectHome=yes', 'PrivateDevices=yes', 'ProtectClock=yes', 'ProtectHostname=yes', 'SystemCallFilter=~@mount @reboot @swap @obsolete @raw-io @debug', 'TemporaryFileSystem=/run:ro', 'BindsTo='+n, 'After='+n, 'Restart=on-failure']:
            self.assertIn(directive, b)
        self.assertIn('StopWhenUnneeded=yes', a)
        self.assertNotIn('WantedBy=', a)

    def test_host_socket_confinement(self):
        unit = m.managed_units('isolated')[3]
        for directive in ('RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK',
                          'SystemCallArchitectures=native', 'PrivateMounts=yes',
                          'SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register',
                          'InaccessiblePaths=-/var/log', 'StandardInput=null'):
            self.assertIn(directive, unit)
        self.assertNotIn('RestrictAddressFamilies=AF_UNIX', unit)

    def test_credentials(self):
        flags, files = m.credential_options(
            ['--allow', '10.203.2.3/32', '--credential', 'api_key=/tmp/private', '--', '/usr/bin/true'])
        self.assertEqual(files, {'api_key': '/tmp/private'})
        self.assertEqual(
            flags, ['--allow', '10.203.2.3/32', '--', '/usr/bin/true'])
        _, _, _, unit = m.managed_units('test-agent', files)
        self.assertIn(
            'LoadCredential=api_key:/var/lib/tunnelbun-agent-vpn/bunagent-test-agent/credentials/api_key', unit)
        self.assertNotIn('/tmp/private', unit)
        for bad in ('../secret=/tmp/key', 'x=/tmp/a\n', 'x', 'x=', 'x\nLoadCredential=/tmp/a'):
            with self.assertRaises(ValueError):
                m.credential_options(
                    ['--credential', bad, '--', '/usr/bin/true'])
        with self.assertRaises(ValueError):
            m.credential_options(
                ['--credential', 'x=/a', '--credential', 'x=/b', '--', '/usr/bin/true'])

    def test_modes_and_exclusive_write(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)/'file'
            old = os.umask(0o077)
            try:
                m.private_write(p, b'hello', 0o644)
            finally:
                os.umask(old)
            self.assertEqual(p.stat().st_mode & 0o777, 0o644)
            with self.assertRaises(FileExistsError):
                m.private_write(p, b'new')
            self.assertEqual(p.read_bytes(), b'hello')


if __name__ == '__main__':
    unittest.main()
