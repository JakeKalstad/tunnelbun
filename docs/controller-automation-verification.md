# Controller automation verification

Baseline: Tunnelbun private AI UX 29. No Pipkin code or application HTML/CSS
layout changes were required; the automation key form gained two explicitly
labeled administrator scope options.

Verified in the execution environment:
- Core Go package tests passed with the actual toolchain.
- Focused control tests passed: legacy REST/MCP authorization, OpenAPI scope,
  controller scope and cross-transport state changes, real connector poll
  dispatch and busy/stale UID rejection, existing application lifecycle and
  mesh policy tests. The missing Web Push module was replaced **only in a
  temporary external test modfile** with a fail-closed stub, not in this
  deliverable. Web Push functionality is not validated by this run.
- Relational Go package tests passed under that same temporary modfile.
- The actual migration DDL was executed using Python SQLite with foreign
  keys enabled. Existing key scope survived, new controller scope could
  be stored and a service key with controller scope was rejected. The
  real Go SQLite driver migration test is included but could not be run here.
- Runner self-tests and Python syntax checks passed.
- Backup tests: nine passed; GPG encryption test failed because the sandbox
  could not start gpg-agent.

Not verified: complete production Go build (the Web Push, pgx and sqlite3
dependencies are not available in this environment); current executable
acceptance run; live PostgreSQL migration, browser, real Kubernetes or
physical device workflows. On staging, back up first, then run the complete
controller-only acceptance suite with real dependencies and perform both
database upgrade drills before a production release. Existing service
keys and network-scoped keys are not elevated by the migration.

The API/MCP remains a bearer-authorized, stateless JSON HTTP subset; no full
external client MCP conformance or release certification is claimed. See
controller-automation.md for the intentional privilege boundaries and
remaining parity work.
