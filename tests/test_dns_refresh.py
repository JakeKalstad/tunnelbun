"""Exercise the real refresh script against temporary files and fake services."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
BASE = """listen-address=10.203.2.1,fd12::1
no-resolv
server=9.9.9.9
address=/ads.example.com/
# tunnelbun-discovered-host
host-record=printer.home.arpa,192.168.50.2,30
# tunnelbun-discovered-host
host-record=postgres.tb-apps.apps.home.arpa,10.203.2.4,30
"""
DISCOVERY = """# tunnelbun-discovered-host
ptr-record=_ipp._tcp.home.arpa,printer._ipp._tcp.home.arpa
# tunnelbun-discovered-host
srv-host=printer._ipp._tcp.home.arpa,printer.home.arpa,631,0,0
# tunnelbun-discovered-host
dns-rr=printer._ipp._tcp.home.arpa,16,SECRET_TXT
"""

class DNSRefresh(unittest.TestCase):
    def run_refresh(self, candidate, old=BASE, *, zdr=False, disabled=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cfg = root / "config"
            cfg.mkdir()
            (cfg / "dnsmasq.conf").write_text(old)
            (root / "candidate").write_text(candidate)
            script = (ROOT / "deploy/tunnelbun-dns-refresh").read_text()
            script = script.replace("/etc/tunnelbun", str(cfg))
            script = script.replace("/usr/local/bin/tunnelbunctl", str(root / "ctl"))
            script = script.replace("/usr/sbin/dnsmasq", str(root / "dnsmasq"))
            executables = {
                "ctl": '#!/bin/sh\ncase "$1" in dns-config) cat "$TEST_ROOT/candidate";; dns-report) echo report >> "$TEST_ROOT/calls";; esac\n',
                "dnsmasq": '#!/bin/sh\nfile=${2#--conf-file=}\nif grep -Eq "SECRET_TXT|INVALID_CORE" "$file"; then echo "dnsmasq: bad option at line 7 of $file SECRET_TXT" >&2; exit 1; fi\n',
                "systemctl": '#!/bin/sh\necho "$*" >> "$TEST_ROOT/calls"\ncase "$1" in is-enabled) [ "$DISABLED" = 0 ];; is-active) exit 1;; esac\n',
            }
            for name, body in executables.items():
                p = root / name
                p.write_text(body)
                p.chmod(0o700)
            path = root / "refresh"
            path.write_text(script)
            env = dict(os.environ, PATH=str(root) + ":" + os.environ["PATH"], TEST_ROOT=str(root),
                       TUNNELBUN_MANAGED_LIST="0", TUNNELBUN_RETENTION="zdr" if zdr else "standard",
                       TUNNELBUN_DNS_LOG_QUERIES="true", DISABLED="1" if disabled else "0")
            result = subprocess.run(["sh", str(path)], env=env, capture_output=True, text=True)
            calls_path = root / "calls"
            self.assertEqual(sorted(p.name for p in cfg.iterdir()), ["dnsmasq.conf"])
            return result, (cfg / "dnsmasq.conf").read_text(), calls_path.read_text() if calls_path.exists() else ""

    def test_dns_sd_recovery_preserves_policy_and_applications(self):
        r, config, calls = self.run_refresh(BASE + DISCOVERY)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(config, BASE)
        self.assertIn("recovered without optional", r.stderr)
        self.assertIn("near line 7", r.stderr)
        self.assertNotIn("SECRET_TXT", r.stderr)
        self.assertIn("start tunnelbun-dns.service", calls)

    def test_invalid_core_is_not_installed(self):
        r, config, calls = self.run_refresh(BASE + "INVALID_CORE\n" + DISCOVERY)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(config, BASE)
        self.assertNotIn("restart", calls)
        self.assertNotIn("start tunnelbun-dns.service", calls)

    def test_controller_no_logging_stops_old_resolver_before_failure(self):
        old = BASE + "log-queries=extra\n"
        r, config, calls = self.run_refresh(BASE + "INVALID_CORE\n" + DISCOVERY, old=old)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(config, old)
        self.assertIn("stop tunnelbun-dns.service", calls)
        self.assertNotIn("restart", calls)

    def test_local_zdr_never_installs_logging_even_on_fallback(self):
        r, config, calls = self.run_refresh(BASE + "log-queries=extra\n" + DISCOVERY, zdr=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(config, BASE)
        self.assertNotIn("report", calls)

    def test_valid_discovery_is_preserved(self):
        candidate = BASE + DISCOVERY.replace("SECRET_TXT", "00")
        r, config, calls = self.run_refresh(candidate, disabled=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(config, candidate)
        self.assertNotIn("recovered", r.stderr)
        self.assertNotIn("\nstart tunnelbun-dns.service", calls)

if __name__ == "__main__":
    unittest.main()
