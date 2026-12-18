import importlib.util
import pathlib
import unittest
import base64
import json
from unittest.mock import patch
from types import SimpleNamespace

p = pathlib.Path(__file__).resolve().parents[1]/'cmd/tunnelbunctl/agent_vpn.py'
spec = importlib.util.spec_from_file_location('agent_vpn', p)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
key = base64.b64encode(b'x'*32).decode()
profile = f'''[Interface]
PrivateKey = {key}
Address = 10.203.2.2/32, fd79::2/128
DNS = 10.203.2.1, fd79::1
[Peer]
PublicKey = {key}
Endpoint = 192.168.0.24:51820
AllowedIPs = 10.203.2.0/24, fd79::/64
PersistentKeepalive = 25
'''


class TestProfile(unittest.TestCase):
    def test_dual_stack(self):
        a, r, d, c = m.profile(profile)
        self.assertEqual(len(a), 2)
        self.assertEqual(len(r), 2)
        self.assertEqual(len(d), 2)
        self.assertNotIn('Address', c)
        self.assertNotIn('DNS', c)

    def test_reject_default(self):
        for route in ('0.0.0.0/0', '::/0'):
            with self.assertRaises(ValueError):
                m.profile(profile.replace('10.203.2.0/24', route))

    def test_reject_hooks(self):
        with self.assertRaises(ValueError):
            m.profile(profile.replace('Address =', 'PostUp = evil\nAddress ='))

    def test_reject_external_dns(self):
        with self.assertRaises(ValueError):
            m.profile(profile.replace('DNS = 10.203.2.1', 'DNS = 8.8.8.8'))

    def test_reject_hostname_endpoint(self):
        with self.assertRaises(ValueError):
            m.profile(profile.replace(
                '192.168.0.24:51820', 'untrusted.local:51820'))

    def test_reject_special_overlaps(self):
        for route in ('128.0.0.0/1', '126.0.0.0/7', 'fe00::/7', '::/1'):
            with self.assertRaises(ValueError):
                m.profile(profile.replace('10.203.2.0/24', route))

    def test_reject_multiple_addresses_same_family(self):
        with self.assertRaises(ValueError):
            m.profile(profile.replace('fd79::2/128',
                      '10.203.2.3/32').replace(', fd79::1', ''))

    def test_reject_mapped_endpoint(self):
        with self.assertRaises(ValueError):
            m.profile(profile.replace('192.168.0.24:51820',
                      '[::ffff:192.168.0.24]:51820'))

    def test_topology(self):
        links = [{'ifname': 'lo'}, {'ifname': 'wg0',
                                    'linkinfo': {'info_kind': 'wireguard'}}]

        def out(v): return SimpleNamespace(stdout=json.dumps(v).encode())
        with patch.object(m, 'run', side_effect=[out(links), out([{'dst': '10.203.2.0/24', 'dev': 'wg0'}]), out([])]):
            m.validate_topology('test')
        with patch.object(m, 'run', side_effect=[out(links+[{'ifname': 'eth0'}])]):
            with self.assertRaises(ValueError):
                m.validate_topology('test')
        with patch.object(m, 'run', side_effect=[out(links), out([{'dst': 'default', 'dev': 'wg0'}])]):
            with self.assertRaises(ValueError):
                m.validate_topology('test')


if __name__ == '__main__':
    unittest.main()
