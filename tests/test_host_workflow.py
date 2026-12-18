"""Exercise installer decision logic without modifying the real host."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent


class HostWorkflow(unittest.TestCase):
    def shell(self, body, *args):
        return subprocess.run(['bash', '-c', 'source deploy/host.sh\n' + body, 'test', *args], cwd=ROOT,
                              capture_output=True, text=True)

    def test_stale_agent_fails_before_reporting(self):
        with tempfile.TemporaryDirectory() as tmp:
            installed = Path(tmp) / 'tunnelbunctl'
            installed.write_text('#!/bin/sh\necho tunnelbunctl 0.14.0-dev\n')
            installed.chmod(0o755)
            r = self.shell('installed_dir=$1; check_agent', tmp)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn('Agent version mismatch', r.stderr)
            self.assertIn('make upgrade', r.stderr)

    def test_current_agent_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'tunnelbunctl').symlink_to(ROOT / 'bin/tunnelbunctl')
            r = self.shell(
                'installed_dir=$1; systemctl() { echo 0; }; check_agent', tmp)
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_running_old_binary_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'tunnelbunctl').symlink_to(ROOT / 'bin/tunnelbunctl')
            r = self.shell(
                'installed_dir=$1; systemctl() { echo 1234; }; sudo() { return 1; }; check_agent', tmp)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn('Running agent differs', r.stderr)

    def test_upgrade_only_existing_agent_no_new_controller(self):
        r = self.shell(r'''
check_host() { :; }
loaded() { [[ $1 == tunnelbunctl.service ]]; }
standard_unit() { :; }
sudo() { if [[ $1 == test ]]; then [[ $2 == -f ]]; else printf 'sudo %s\n' "$*"; fi; }
was_running() { [[ $1 == tunnelbunctl.service ]]; }
active() { return 1; }
controller_files() { echo UNEXPECTED_CONTROLLER; }
agent_files() { echo AGENT_FILES; }
assert_active() { :; }
versions() { :; }
upgrade
''')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn('UNEXPECTED_CONTROLLER', r.stdout)
        self.assertLess(r.stdout.index('stop tunnelbunctl.service'),
                        r.stdout.index('AGENT_FILES'))
        self.assertLess(r.stdout.index('AGENT_FILES'),
                        r.stdout.index('start tunnelbunctl.service'))
        self.assertIn('restart make dev', r.stdout)

    def test_custom_agent_state_refuses_before_stopping_services(self):
        r = self.shell(r'''
check_host() { :; }
loaded() { [[ $1 == tunnelbunctl.service ]]; }
standard_unit() { :; }
sudo() { if [[ $1 == test ]]; then return 1; fi; echo UNEXPECTED_MUTATION; }
upgrade
''')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('No standard agent state', r.stderr)
        self.assertNotIn('UNEXPECTED_MUTATION', r.stdout)

    def test_publish_ca_sets_public_parent_and_file_modes(self):
        r = self.shell(r'''
sudo() { printf 'sudo %s\n' "$*"; }
put() { printf 'put %s\n' "$*"; }
openssl() { printf 'openssl %s\n' "$*"; }
publish_ca
''')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(
            'install -d -o root -g root -m 0755 /usr/local/share/tunnelbun', r.stdout)
        self.assertIn(
            'put 0644 /var/lib/tunnelbun/tls/ca.crt /usr/local/share/tunnelbun/ca.crt', r.stdout)
        self.assertLess(r.stdout.index('install -d'),
                        r.stdout.index('put 0644'))
        self.assertIn('openssl x509', r.stdout)

    def test_publish_ca_diagnoses_unreadable_certificate(self):
        r = self.shell(r'''
sudo() { :; }
put() { :; }
openssl() { return 1; }
publish_ca
''')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('Controller installation is retained', r.stderr)
        self.assertIn('namei -l', r.stderr)

    def test_optional_service_states(self):
        r = self.shell("""
systemctl() {
  case "$1:$2:${4:-}" in
    show:missing.service:LoadState) echo not-found;;
    show:*:LoadState) echo loaded;;
    show:*:ActiveState) echo inactive;;
    is-enabled:enabled.service:) echo enabled;;
    is-enabled:*) echo disabled; return 1;;
  esac
}
service_summary Missing missing.service yes
service_summary Stopped enabled.service yes
service_summary Disabled disabled.service yes
""")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('Not installed (optional)', r.stdout)
        self.assertIn('Needs repair (enabled, stopped)', r.stdout)
        self.assertIn('Not running (disabled)', r.stdout)

    def test_upgrade_restores_running_dns_and_relay_after_tunnel(self):
        r = self.shell("""
check_host() { :; }
loaded() { [[ $1 == tunnelbunctl.service ]]; }
standard_unit() { :; }
sudo() { if [[ $1 == test ]]; then [[ $2 == -f ]]; else printf 'sudo %s\\n' "$*"; fi; }
was_running() { [[ $1 == tunnelbunctl.service ]]; }
active() { [[ $1 == tunnelbun-dns.service || $1 == tunnelbun-turn.service || $1 == tunnelbun-dns-refresh.timer ]]; }
agent_files() { echo AGENT_FILES; }
assert_active() { :; }
versions() { :; }
upgrade
""")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertLess(r.stdout.index('start tunnelbunctl.service'),
                        r.stdout.index('wait-tunnel'))
        self.assertLess(r.stdout.index('wait-tunnel'),
                        r.stdout.index('start tunnelbun-dns.service'))
        self.assertLess(r.stdout.index('wait-tunnel'),
                        r.stdout.index('start tunnelbun-turn.service'))

    def test_legacy_controller_upgrade_refuses_before_mutation(self):
        r = self.shell(r''' 
check_host() { :; }
loaded() { [[ $1 == tunnelbun.service ]]; }
standard_unit() { :; }
sudo() { if [[ $1 == test ]]; then [[ $3 == "$control_env" ]]; else echo UNEXPECTED_MUTATION; fi; }
upgrade
''')
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertIn(
            'Upgrade requires an initialized relational controller', r.stderr)
        self.assertNotIn('UNEXPECTED_MUTATION', r.stdout)

    def test_build_id_matches_binaries(self):
        stamp = subprocess.check_output(
            ['python3', 'deploy/build-id.py'], cwd=ROOT, text=True).strip()
        version = (ROOT / 'internal/buildinfo/version.go').read_text().split(
            'const Version = \"', 1)[1].split('\"', 1)[0]
        for name in ('tunnelbun', 'tunnelbunctl'):
            output = subprocess.check_output(
                [str(ROOT / 'bin' / name), 'version'], text=True).strip()
            self.assertEqual(output, f'{name} {version} ({stamp})')


if __name__ == '__main__':
    unittest.main()
