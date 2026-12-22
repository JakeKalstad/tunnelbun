"""Run the existing browser workflow on a fresh loopback-only controller."""
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from journeys import Client, fixture_env, port, process
with tempfile.TemporaryDirectory(prefix="tunnelbun-browser-e2e-") as d:
    root=Path(d)
    pw=root/"pw"
    pw.write_text(secrets.token_urlsafe(32))
    pw.chmod(0o600)
    p=port()
    base=f"http://127.0.0.1:{p}"
    env=fixture_env(root)
    env.update(BASE_URL=base, LISTEN_ADDR=f"127.0.0.1:{p}", LOCAL_MODE="false",
               DATABASE_DRIVER="sqlite", STATE_FILE=str(root/"state.sqlite3"),
               BOOTSTRAP_USER="admin",BOOTSTRAP_PASSWORD_FILE=str(pw))
    with process(Path(sys.argv[1]),[],root,env,Client(base),"/healthz"):
        args=[sys.executable,str(Path(__file__).resolve().parents[1]/"browser_smoke.py"),
              "--base",base,"--password",str(pw)]
        if len(sys.argv)>2: args+=["--chromium",sys.argv[2]]
        subprocess.run(args,check=True,timeout=150)
