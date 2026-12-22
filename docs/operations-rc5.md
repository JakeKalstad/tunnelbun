# Tunnelbun V23 — RC5 clean-start persistence and signing-key lifecycle

> **Current persistence status:** schema 5 relational SQLite/PostgreSQL is now the sole controller storage architecture. Legacy persistence descriptions below are historical; use [current database operations](dual-database.md) for setup and verification gates. No legacy migration is planned.

Version: 0.23.0-rc.5. This is an unreleased fresh-install candidate. RC4 JSON data is deliberately not migrated. Existing source branding and service identifiers are retained (`tunnelbun`, `tunnelbunctl`, `/var/lib/tunnelbun`, `/etc/tunnelbun`, `bun0`). No existing deployment is modified by this archive.

## Start fresh

On a new Debian/Ubuntu system, run `./deploy/quickstart.sh` as a normal sudo-capable user. This installs missing build dependencies, including GCC and SQLite development headers, then invokes `make install`. The controller links the OS SQLite library through CGO; the agent stays a static Go executable, including both AMD64 and ARM64 bundles. Use a patched supported Go and SQLite release. For checkout-local development run `make dev`. Use a stable mDNS origin. Old controller directories are refused; do not point RC5 at RC4 state. If an old prototype is disposable, review and explicitly run its `make uninstall` destructive reset or use a new host/checkout. The new `make upgrade` refuses a standard installed controller without the new database and marker before stopping services. Do not downgrade SQLite data to JSON-only binaries.

## Persistence design

- Authoritative `state.sqlite3` at `/var/lib/tunnelbun/state.sqlite3` or `data/state.sqlite3`. Override with `STATE_FILE` only for a custom deployment. `IDENTITY_FILE` is no longer used by the controller.
- One exclusive process lock. Initialization constructs both registries in memory, commits them in one SQLite transaction, validates and syncs the candidate, writes a separate recovery marker, and publishes the database without overwrite. A crash during initial publication may require explicit fresh setup; it must not recreate identity automatically.
- Schema `user_version=1`, two named registry rows with primary key, constrained name, positive revision and non-empty payload. Each mutation atomically replaces its own snapshot and increments its revision. SQLite rollback journal, full synchronous durability, busy timeout, trusted schema disabled and secure delete enabled. Startup validates the version, quick integrity check, and presence of both snapshots. Domain stores validate their own structures. Database and marker must both exist or both be absent on first start. Unsafe files and unexpected sidecars are rejected. A hot rollback journal may be recovered by SQLite at startup.
- This is **transactional snapshot storage**, not a normalized relational data model. It does not yet provide atomic updates spanning arbitrary network and identity operations, multi-writer support or HA. The schema is versioned and unknown versions are refused, but no future migration/rollback framework has been exercised. The database contains secrets and is not encrypted at rest. Secure delete is not a guarantee of forensic erasure, particularly with historical backups and storage media.
- Standard local CA material is stored separately in `tls/`. If a first startup is interrupted after the database is created but before the CA is created, startup fails closed; recover a consistent snapshot or explicitly reset the disposable installation. All files reside under a trusted private directory.

## Encrypted backup and recovery

For the standard installed local-TLS controller, stop it first (`sudo systemctl stop tunnelbun.service`). Run:

```sh
make backup BACKUP=/absolute/path/tunnelbun.gpg
make restore-check BACKUP=/absolute/path/tunnelbun.gpg NAME=verification-1
sudo systemctl start tunnelbun.service
```

The offline snapshot contains the database, initialization marker, CA and control configuration, plus optional TURN files. Backup and staged restore check database integrity, schema version, registry presence and JSON structure. Backup refuses a database with a journal or other sidecar; restart and cleanly stop the controller to recover a hot journal first. Staging does not overwrite live state. To restore to a replacement standard installation, stop the service, retain the existing directory separately, place the staged `state/` members under `/var/lib/tunnelbun/` owned by `tunnelbun:tunnelbun` with directory mode 0700 and file mode 0600, and the staged `config/` members under `/etc/tunnelbun/` with root ownership and private modes. Review the environment file and restore the exact issuer hostname. Recreate the lock through controller startup; verify login, JWKS, CA fingerprint, and device configuration. Delete staging plaintext after verification. Agent credentials and local agent state are separate and must be backed up independently. Custom external TLS/database paths need a bespoke snapshot procedure. Keep multiple encrypted copies and validate restores on a separate host; retention, unattended schedules and a live DR drill are still open.

## OIDC signing key lifecycle

The administrator can rotate the 3072-bit RSA signing key offline. The old public key remains in JWKS for 24 hours (ID tokens are five minutes), with a maximum of eight overlapping retired keys. Old private keys are not retained in the active registry. Rotation commits the new private key and old public key together, and emits an identity audit event. Expired public keys are excluded from JWKS and pruned at the next rotation. For emergency revocation, use `revoke-oidc-keys --confirm` instead; see [identity security](identity-security.md). An old private key may remain in earlier encrypted backups; keep those protected. Restarting the controller clears in-memory sessions, authorization codes and opaque access tokens.

Standard installed controller (after verified backup):

```sh
sudo systemctl stop tunnelbun.service
sudo systemd-run --wait --pipe --collect -p User=tunnelbun -p Group=tunnelbun \
  -p EnvironmentFile=/etc/tunnelbun/control.env \
  /usr/local/bin/tunnelbun rotate-oidc-key --confirm
sudo systemctl start tunnelbun.service
```

Development controller: stop it, then `./bin/tunnelbun rotate-oidc-key --confirm` from the checkout with the same `STATE_FILE` and `BOOTSTRAP_USER` as the controller. The operator must select an active administrator through `BOOTSTRAP_USER`. Rotation refuses a running writer through the state lock. Check the discovery issuer and JWKS after restart, then reauthenticate clients.

## Remaining implementation work

| Priority | Status | Next work |
|---|---|---|
| P0 | Partial | Normalize persistence, cross-registry transactions, future migration framework, rollback semantics and backup scheduling |
| P0 | Partial | TOTP MFA, recovery codes, admin MFA policy, emergency key revocation, OIDC refresh and conformance |
| P0 | Outstanding | Explicit NVIDIA GPU assignment and runtime confinement |
| P0 | Partial | Network policy enforcement and agent process/filesystem isolation |
| P1 | Outstanding | Independent automation service identities, MCP OAuth and approvals |
| P1 | Partial | Persistent agent dashboard and desired-state reconciliation |
| P1 | Outstanding | Durable external audit, tracing and alerts |
| P1 | Outstanding | Release provenance/signing, PostgreSQL/HA |

Physical deployment, external vulnerability checks and independent security verification remain operator-side gates, not work marked complete by source changes.

## Verified source checks

`make test-all` completed successfully: native controller/agent builds, AMD64 and ARM64 agent bundles, full race-enabled Go suite, Go vet, 37 Python regression tests, real-process SQLite restart and offline signing-key rotation, RTC JavaScript syntax and permission recovery. The SQLite subprocess interruption test confirms an uncommitted registry update is rolled back. `go mod verify` passed. Build fingerprint: `4dab1a5d6252b2f7`. Physical deployment and vulnerability scanning were not performed in this pass.
