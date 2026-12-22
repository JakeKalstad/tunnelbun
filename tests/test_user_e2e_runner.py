import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
import stat

spec=importlib.util.spec_from_file_location("runner",Path(__file__).resolve().parent/"user_e2e/run.py")
runner=importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)

class AcceptanceReporting(unittest.TestCase):
    def test_report_status(self):
        with tempfile.TemporaryDirectory() as d:
            directory=Path(d)
            rows=[dict(name="safe<script>",layer="fixture",status=status,seconds=1,reason="why",log="")
                  for status in ("PASS","FAIL","BLOCKED","SKIP")]
            result=runner.report(directory,rows,"standard")
            self.assertEqual(result["exit_code"],1)
            self.assertEqual(json.loads((directory/"report.json").read_text())["summary"],
                             {"PASS":1,"FAIL":1,"BLOCKED":1,"SKIP":1})
            self.assertEqual(ET.parse(directory/"junit.xml").getroot().attrib["failures"],"2")
            self.assertIn("safe&lt;script&gt;",(directory/"report.html").read_text())

    def test_report_bundle_excludes_fixture_state(self):
        with tempfile.TemporaryDirectory() as d:
            directory=Path(d)
            runner.report(directory,[],"standard")
            (directory/"provenance.json").write_text("{}")
            (directory/"logs").mkdir()
            (directory/"logs"/"failed.log").write_text("test failure")
            (directory/"fixture-home").mkdir()
            secret=directory/"fixture-home"/"private-token"
            secret.write_text("do not include")
            (directory/"logs"/"symlink.log").symlink_to(secret)
            result=runner.bundle_report(directory)
            with zipfile.ZipFile(result) as archive:
                self.assertEqual(set(archive.namelist()),
                                 {"report.html","report.json","junit.xml","provenance.json","logs/failed.log"})
                self.assertEqual(archive.read("logs/failed.log"),b"test failure")
                self.assertIsNone(archive.testzip())
            self.assertEqual(stat.S_IMODE(result.stat().st_mode),0o600)

    def test_process_exit_and_timeout(self):
        with tempfile.TemporaryDirectory() as d:
            directory=Path(d)
            status,_=runner.execute([sys.executable,"-c","print('fixture')"],directory,{},directory/"pass.log",3)
            self.assertEqual(status,"PASS")
            self.assertIn("fixture",(directory/"pass.log").read_text())
            status,_=runner.execute([sys.executable,"-c","import time;time.sleep(30)"],directory,{},directory/"timeout.log",.1)
            self.assertEqual(status,"FAIL")

if __name__=="__main__":unittest.main()
