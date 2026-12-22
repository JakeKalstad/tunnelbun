"""Exercise the generated launcher wait logic without a Kubernetes cluster."""
import pathlib
import subprocess
import unittest


class JobWaitTests(unittest.TestCase):
    def test_terminal_states(self):
        source = (pathlib.Path(__file__).resolve().parents[1] / 'internal/control/aiquickstart.go').read_text()
        helper = source.split('wait_ai_job() {', 1)[1].split('\napi=$(kubectl', 1)[0]
        helper = 'wait_ai_job() {' + helper.replace('%%', '%')
        import json, os
        def state(*conditions, deletion=None):
            return json.dumps({"metadata": {"deletionTimestamp": deletion}, "status": {
                "conditions": [{"type": t, "status": status} for t, status in conditions]}})
        cases = [
            (state(("Complete", "True")), 0, 0),
            (state(("SuccessCriteriaMet", "True"), ("Complete", "True")), 0, 0),
            (state(("Complete", "True"), ("Failed", "True")), 0, 1),
            (state(("FailureTarget", "True")), 0, 1),
            (state(("Complete", "True"), deletion="2026-12-21T00:00:00Z"), 0, 1),
            ("not-json", 0, 1), ("", 1, 1),
        ]
        for output, code, expected in cases:
            with self.subTest(output=output, code=code):
                script = 'kubectl() { printf "%s" "$STATE"; return "$RC"; }\n' + helper + '\nwait_ai_job stage 10\n'
                result = subprocess.run(['sh', '-c', script], env=dict(os.environ, STATE=output, RC=str(code)), timeout=5, capture_output=True)
                self.assertEqual(result.returncode, expected)

    def test_activation_fence(self):
        import os
        source = (pathlib.Path(__file__).resolve().parents[1] / 'internal/control/aiquickstart.go').read_text()
        helper = 'stage_active() {' + source.split('stage_active() {', 1)[1].split('\nstage_active ||', 1)[0].replace('fi%s', 'fi')
        for state, rc, expected in [('original|', 0, 0), ('replacement|', 0, 1), ('original|deleting', 0, 1), ('', 1, 1)]:
            script = 'launch_allowed() { return 0; }\n' + 'kubectl() { printf "%s" "$STATE"; return "$RC"; }\nstage_uid=original\n' + helper + '\nstage_active\n'
            result = subprocess.run(['sh', '-c', script], env=dict(os.environ, STATE=state, RC=str(rc)), timeout=5)
            self.assertEqual(result.returncode, expected)

    def test_durable_cancel_marker(self):
        import os
        source = (pathlib.Path(__file__).resolve().parents[1] / 'internal/control/aiquickstart.go').read_text()
        helper = 'launch_allowed() {' + source.split('launch_allowed() {', 1)[1].split('\nlaunch_allowed ||', 1)[0]
        for state, rc, expected in [('', 0, 0), ('true', 0, 1), ('', 1, 1)]:
            script = 'kubectl() { printf "%s" "$STATE"; return "$RC"; }\n' + helper + '\nlaunch_allowed\n'
            result = subprocess.run(['sh', '-c', script], env=dict(os.environ, STATE=state, RC=str(rc)), timeout=5)
            self.assertEqual(result.returncode, expected)
