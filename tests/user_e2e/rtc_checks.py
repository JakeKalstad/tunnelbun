"""Existing RTC client permission, directory, and push integration contracts."""
import subprocess
for test in ("rtc_permission.cjs","rtc_directory.cjs","rtc_push.cjs"):
    subprocess.run(["node","tests/"+test],check=True,timeout=30)
