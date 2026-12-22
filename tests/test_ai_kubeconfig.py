import contextlib
import importlib.util
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location('ai_kubeconfig', Path(__file__).resolve().parents[1]/'deploy/ai-kubeconfig.py')
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class TestResolver(unittest.TestCase):
    def test_exact_binding(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {'KUBECONFIG':'wrong'}):
            path = str(Path(tmp)/'private config')
            Path(path).touch()
            apps = Mock()
            apps.SetupError = RuntimeError
            api = 'https://127.0.0.1:32783'
            apps.read_config.return_value = dict(admin_kubeconfig=path, api=api, api_ca='ca')
            apps.cluster_details.return_value = (api, 'ca')
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(mod.resolve(apps, ['id','ctx',api]), 0)
            self.assertEqual(out.getvalue().strip(), path)
            self.assertEqual(os.environ['KUBECONFIG'], path)
            apps.resolve_config.assert_called_once_with(connector_id='id', context='ctx')
            apps.cluster_details.return_value = (api, 'different-ca')
            apps.kubectl.reset_mock()
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(mod.resolve(apps, ['id','ctx',api]), 1)
                self.assertEqual(out.getvalue(), '')
            apps.kubectl.assert_not_called()
