import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from test_cluster_apps import apps

class ServiceTests(unittest.TestCase):
    def test_unit_has_no_token_and_escapes_specifiers(self):
        text = apps.service.unit_text('/a path/100%/script.py', '/a/$config.json')
        self.assertIn('100%%', text)
        self.assertIn('$$config', text)
        self.assertIn('managed-run', text)
        self.assertNotIn('sudo', text)
        with self.assertRaises(ValueError):
            apps.service.unit_name('../bad')
        with self.assertRaises(ValueError):
            apps.service.quote('bad\npath')

    def test_install_and_refuse_unrelated(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(apps.service, 'systemctl') as ctl:
            root = Path(tmp)
            cid = 'A'*43
            apps.service.install(cid, root/'script.py', root/'config.json', root)
            unit = root/apps.service.unit_name(cid)
            self.assertTrue(unit.read_text().startswith(apps.service.MARKER))
            self.assertEqual(ctl.call_count, 3)
            unit.write_text('unrelated')
            with self.assertRaises(RuntimeError):
                apps.service.install(cid, root/'script.py', root/'config.json', root)
