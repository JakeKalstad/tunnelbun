# Acceptance regression correction (UX 31)

The supplied controller-only run revealed three distinct problems:
the restart test expected SQLite schema v4 rather than v5, the simulated
Kubernetes API did not implement the current storage and readiness contract,
and uninstall tests attempted to inspect live machine processes and agent state.

The restart assertion now checks v5. The Kubernetes fixture tracks namespace
identity, named PVCs and pod readiness, and tests verify standard-mode workspace
persistence and ZDR isolation. Uninstall tests use isolated process and agent
fixtures; the real uninstaller filters unrelated processes before accessing
their environments and refuses to signal unverifiable candidates. The existing
ownership and deletion checks remain in force.

The user acceptance runner includes a private report.zip with its logs,
JUnit, JSON, HTML and provenance, where present. Fixture files and credentials
are not deliberately included; review the logs before sharing the archive.

## Local verification

* Standard and ZDR launcher fixture tests: 2 passed.
* Uninstall tests: 16 passed.
* Acceptance runner tests: 3 passed.
* Full Python discovery: 243 tests, 3 failures, 2 errors, 4 skips.
  The failures/errors concern absent built controller/agent binaries and
  failure to start GPG agent in this execution environment.
* Full Go control package: only TestRTCAndClusterAccess failed, because
  the temporary offline Web Push substitute does not provide Web Push.
  This substitute is not shipped. A real production build and full live
  acceptance run remain to be rerun on the user's host.

Run from the updated source: `make test-tunnelbun-user`.
No actual GPU, live inference or production API/MCP readiness is certified
by these fixture results.
