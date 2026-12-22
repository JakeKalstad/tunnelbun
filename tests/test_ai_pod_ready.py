import importlib.util
import pathlib
import unittest
spec = importlib.util.spec_from_file_location('ready', pathlib.Path(__file__).resolve().parents[1] / 'deploy/ai-pod-ready.py')
ready = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ready)

class ReadinessTests(unittest.TestCase):
    def test_sidecar_ready_model_dead(self):
        self.assertEqual(ready.state({'status': {'phase': 'Running', 'containerStatuses': [{'state': {'terminated': {'exitCode': 1}}}, {'ready': True}]}}), 'container-exited')
    def test_waiting(self):
        self.assertEqual(ready.state({'status': {'phase': 'Running'}}), 'waiting')
    def test_ready(self):
        self.assertEqual(ready.state({'status': {'conditions': [{'type': 'Ready', 'status': 'True'}]}}), 'ready')
    def test_image_failure(self):
        self.assertEqual(ready.state({'status': {'containerStatuses': [{'state': {'waiting': {'reason': 'ImagePullBackOff'}}}]}}), 'container-startup-failed')
