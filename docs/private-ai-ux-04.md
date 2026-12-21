# Private AI UX 04 — secure pairing and provisioning recovery

Baseline: tunnelbun-private-ai-ux-03.zip, SHA-256 45c9239622afbc0f8c66cb2e1e6764c074622c033fef94fa6f2b030e39b9f56c.

## Changes

- Registration-specific local setup is the default, with a detected active Kubernetes context, verified CA default, explicit administrator code approval and separate local authorization. A short-lived bounded challenge is process-local; credential activation and revocation are durable. No normal registration response contains a bearer. Explicit terminal-only issuance cannot overwrite an active identity.
- The private selection and typed job checkpoint survive restarts; the assistant never automatically replays interrupted work. Cancel uses the fixed worker's process group. Local candidate credentials are mode 0600 and separate from operational state.
- New guided bootstrap uses a stable dedicated namespace and private ownership receipt; retries validate existing objects, including RBAC rules and bindings, and create only missing fixed objects. Original context/GPU options are restored. No adoption, arbitrary command interface or controller-side Kubernetes authority is added.
- Durable historical setup state and reviewed, immutable model deployment preferences survive controller restarts. Model preference records bind to the originating verified connector scope. Fresh inventory and independent ZDR preflight remain mandatory.
- Additive SQLite/PostgreSQL-compatible tables: cluster_setup_jobs and ai_launch_plans. They are created by the existing owner-checked schema upgrade; installations need database DDL permission. Back up before upgrading. Revocation and workspace forget remove their respective operational records.
- Existing formatted server-rendered HTML/CSS is preserved. No new third-party dependencies.

## Verification

- Go 1.23.12: `GOPROXY=off go test ./...` passed all packages after production changes.
- Real SQLite integration: `go test ./integrations/dbdrivers -run TestSQLiteProvisionPairAndPlanRoundTrip -count=1` passed. Exercises additive schema migration, pending/approved pairing across repository reopen, saved setup checkpoint, immutable plan/watch round-trip, and revocation cleanup.
- Controller and agent built successfully with matching source build ID f97d29b2faf01877.
- Python full regression: 187 tests run; 182 passed, 4 skipped, 1 error. The error was the unchanged encrypted-backup test: the environment could not start gpg-agent, which prevented encryption. Host workflow tests passed with newly built binaries. All 56 focused provisioning/cluster/secure-pairing tests passed (38 + 12 + 6).
- Python modules compiled and SQLite DDL/foreign-key cascade smoke passed.
- Native browser smoke attempted but blocked: /usr/bin/chromium wrapper exists, /usr/lib/chromium/chromium executable is missing. HTTP handler regression tests passed instead.
- Real PostgreSQL, live Minikube/NVIDIA, live TLS pairing in a browser and real cluster interruption/admission behavior were not exercised here.

## Status and remaining work

P0.1: context discovery and secure pairing implemented; live deployment acceptance remains to be tested on the management host.

P0.2: guided local connector provisioning now has persistent selection, credential recovery, typed checkpoints, cancellation, scoped resource recovery and durable controller status. Confirmed model deployment settings are also saved. The generated terminal-only Private AI model download/launch is **not** a durable per-stage typed job; reliable mid-model-download cancellation/resumption and legacy terminal bootstrap recovery remain outstanding. Cancellation of local setup preserves any completed resources and does not guarantee cleanup. Never confuse saved progress with fresh cluster health or ZDR attestation.

See ux-provisioning-unification.md for the operator workflow.
