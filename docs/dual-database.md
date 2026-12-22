# Relational persistence (development)

**Schema 4 is the only supported controller database.** SQLite is the default and PostgreSQL is selectable. Tunnelbun is still in local development; no legacy JSON or SQLite snapshot migration is supplied. Existing state is never automatically deleted or overwritten. Use a fresh private state directory and, for PostgreSQL, a dedicated empty database. This is not a production release or an HA controller.

## Architecture

- The standard controller and administrative commands use `core.StateRepository[T]` and the typed repositories in `internal/relational`. No legacy SQLite snapshot package or implicit HTTP identity-file fallback is used. Explicit file-backed domain fixtures remain for unit tests.
- Schema, network state, identity state and installation ID bootstrap in one database transaction. The private local `<STATE_FILE>.relational-installation` marker binds the database to its driver and installation ID. Missing state, mismatched identity, incompatible schema, unsafe files and partial initialization fail closed. A failed first initialization may require selecting a new empty directory/database; do not delete the marker to recover existing state.
- SQLite uses one pooled connection, foreign keys and a busy timeout. PostgreSQL uses a dedicated advisory-lock session, ownership fencing and a lease health check. These are single-controller safeguards, not HA; a lost lease may leave a brief stale-read window. Avoid transaction-pooling proxies for PostgreSQL.
- Network and identity changes commit with their audit records and use a shared audit cursor. Arbitrary cross-domain transactions, fully entity-driven mutations and distributed sessions remain outstanding. Domain stores still compare complete typed in-memory states.
- Local TLS authority, TURN configuration, agent enrollment and installation marker are separate files, not legacy authoritative registry snapshots.

## Build and verification

The standard controller imports both pinned SQL drivers (`pgx/v5` and `mattn/go-sqlite3`) through `integrations/dbdrivers`. No build tag or alternate controller binary is required. A connected machine with Go 1.23+, a C compiler, and Go module access is needed on the first build. Agents remain static Go builds.

```sh
make deps       # resolves transitive dependencies and generates go.sum
make build
make test
```

Commit the generated `go.sum`. When it is missing, the normal controller and test targets run `make deps` automatically. Dependency downloads were blocked by DNS in the implementation environment; the driver-linked executable, live driver tests and PostgreSQL installation remain unverified. Do not treat driver-independent tests as live integration tests.

```sh
make test-offline
python3 -B -m unittest discover -s tests -p test_relational_schema.py
python3 -B -m unittest discover -s tests -p test_backup.py
```

The offline target runs the internal packages and compiles/tests the controller source without registering external drivers. It cannot test a real SQL connection. The standard suite includes actual SQLite driver tests. After building, run `python3 tests/storage_smoke.py --new bin/tunnelbun` to check restart, authentication, device configuration, OIDC key rotation and state-loss refusal.

## Local development

Use a new checkout or an unused state directory. `make dev` prompts for a bootstrap password on the first start and uses SQLite without any database environment configuration. To keep a prior checkout's disposable files without deleting them, set a fresh path explicitly:

```sh
umask 077
mkdir -p "$PWD/data-relational"
STATE_FILE="$PWD/data-relational/state.sqlite3" make dev
```

Do not share local TLS state between separate database installations. Re-enrol disposable devices and trust the newly issued CA when switching to a new installation. The old `DATABASE_FORMAT` setting must be unset; `DATABASE_INITIALIZE` is no longer required. Administrative commands cannot create a new database.

## PostgreSQL

Create a dedicated empty database and a restricted role able to create its schema. Store its DSN in a private regular file (0600; no symlinks), using verified TLS (`sslmode=verify-full`) for remote connections. Do not expose credentials on command lines or in source archives. For development use a separate local anchor directory:

```sh
umask 077
mkdir -p "$PWD/data-postgres"
export STATE_FILE="$PWD/data-postgres/state.sqlite3"
export DATABASE_DRIVER=postgres
export DATABASE_DSN_FILE=/absolute/path/to/private/database-dsn
make dev
```

For a standard fresh systemd installation on a clean host:

```sh
DATABASE_DRIVER=postgres DATABASE_DSN_FILE=/absolute/path/to/private/database-dsn make install
```

The installer copies the DSN into the service-owned private state directory and sets `DATABASE_DRIVER` and `DATABASE_DSN_FILE` in the service environment. PostgreSQL uses `STATE_FILE` as a local anchor for the lock and marker; no SQLite database file is created. Connection failures never fall back to SQLite. Installed upgrades preserve the current configuration and require matching relational state. Stop the controller before administrative commands; use the same database and local anchor.

## Backup and recovery

For the standard installed controller, stop `tunnelbun` before the default offline backup. SQLite snapshots validate schema 4 or 5, integrity, foreign keys, repository sentinels, active signing key and the installation ID. PostgreSQL snapshots use `pg_dump --format=custom`, the matching local installation marker, CA and configuration. PostgreSQL needs libpq and compatible `psql`, `pg_dump`, and `pg_restore` executables. Its default DSN file is `/var/lib/tunnelbun/database-dsn`; the CLI accepts a private `--dsn-file` override. The DSN itself is not archived as a separate file. Use a dedicated database, with no unrelated schemas or concurrent writers. The controller's local lock is not a remote backup lock.

```sh
# Stop the installed controller first (SQLite or PostgreSQL).
sudo systemctl stop tunnelbun
make backup BACKUP=/absolute/path/tunnelbun.gpg
sudo systemctl start tunnelbun

# SQLite only: native online snapshot of a running installation.
make backup-online BACKUP=/absolute/path/tunnelbun-online.gpg

# Decrypt and stage; never switches the live controller.
make restore-check BACKUP=/absolute/path/tunnelbun.gpg NAME=drill

# PostgreSQL only: restore to a separately provisioned, isolated EMPTY database.
make restore-postgres BACKUP=/absolute/path/tunnelbun.gpg NAME=pg-drill \
  RECOVERY_DSN_FILE=/absolute/path/private-recovery-dsn
```

Online SQLite uses the native backup API, including committed WAL state. Do not install, upgrade or rotate the local CA during online backup. Metadata changes detected during the snapshot abort it. Scheduled backup remains offline. PostgreSQL restore uses a single transaction, refuses a nonempty target and performs structural validation after commit; a post-commit validation failure leaves a recovery database to inspect or discard. Never use the live database as the target. `restore-check` verifies the archive and PostgreSQL dump listing, not full PostgreSQL recovery. No command switches the active service or automatically deletes existing state.

The encrypted archive has a bounded size and private permissions. Native snapshot files temporarily exist as plaintext in private temporary directories before encryption, and staged recovery contains plaintext keys and data. Use trusted encrypted storage for temporary and staging directories, protect credentials, and clean up after testing. Keep the matching marker, identity encryption key, CA and configuration together; supply a new private recovery DSN separately. These paths are implemented but live PostgreSQL backup and restore remain unverified.

## Atomic access changes

The production HTTP controller requires a shared transaction coordinator. Administrative user edits, group deletion and LDAP imports stage validated identity changes under the network-then-identity lock order. Device revocations, gateway removal, legacy network invitations, user automation credentials and both audit streams are committed in one fenced SQL transaction. Live state is published only after commit succeeds; device observations and peer indexes are invalidated as appropriate. An unconfirmed cross-domain COMMIT stops the controller, allowing restart to reload authoritative database state instead of continuing with a potentially stale cache. Independent domain commits and targeted entity writes now use the same fail-stop safeguard when a driver cannot confirm COMMIT.

The staging path still clones and compares domain state and is intentionally single-controller. The private test fixture constructor supports non-atomic file fixtures only for existing unit tests. Network creation continues to use the established lazy identity-group provisioning behavior, and identity invitation acceptance already commits membership and consumption together in the identity repository. Network retirement now commits network removal, group removal, membership changes, unused invitation revocation and audit events atomically. Active devices must still be revoked first; historical retired devices and consumed invitations are retained. The controller rejects recreation of a retired network access group.

Mock transaction tests exercise fencing, identity write failure, network write failure after identity writes, and an unconfirmed commit. A driver-backed SQLite regression (`TestRelationalSQLiteAtomicAccessChange`) injects an SQL trigger failure and checks state and audit history across restart. Run that test with real drivers before relying on the backend in production.

## Targeted entity mutations

Administrative device revocation and MFA verification now use direct entity-level SQL mutations when backed by the relational repositories. Device revocation removes its gateway (when present), clears the token hash and writes an audit event in one fenced transaction. Recovery-code verification conditionally deletes one hash; TOTP verification conditionally advances the accepted step. Both verify the current user version and credential replay state and include the audit event. Missing or stale rows abort the entire transaction. In-memory publication follows successful commit. Retired-device tombstone revocation still uses the general repository. Explicit file fixtures retain the original snapshot path.

Network existence checks no longer clone the complete registry. Targeted operations now also include device enrollment (with invitation consumption), endpoint updates, creation and revocation of user automation credentials and independent service identities, revision-checked workload desired state, and inventory reconciliation. Membership changes retain the shared identity/access transaction but project only changed identity records to SQL. When no access revocation is required, reconciliation avoids cloning and projecting the network domain. Bounded audit histories are updated in place after durable success; staged identity changes retain all audit events until final commit.

Startup checks relational invariants including the global audit cursor and contiguous per-domain sequences, retired network/device overlap, duplicate device public keys, revoked gateways and tokens, recovery codes without MFA, and retired groups or unused invitations. Domain loaders separately validate administrator availability, key material, network prefixes and stored access policies. These are targeted checks, not a proof of all possible invariants or a replacement for database integrity checks. Some less frequent mutations still clone and compare domain state; the controller remains single-owner. Domain-layer benchmarks use mock repositories, not SQL throughput.

## Remaining verification gates

1. On a connected machine: `make deps`, commit `go.sum`, `make build`, `make test`, `make vet`. Run driver-linked integration tests and `python3 tests/storage_smoke.py --new bin/tunnelbun` on a clean state directory.
2. Run a dedicated PostgreSQL development installation, check bootstrap, restart, ownership fencing, enrollment, group changes, MFA replay prevention and workload revisions; repeat failure/rollback tests with real SQL drivers.
3. Verify offline and online SQLite encrypted backups and isolated restoration, including committed data, audit sequences, CA and identity material. Run PostgreSQL dump and restore to an isolated empty database and start a separate recovery controller against it. Confirm nonempty restore targets are rejected. Remove private staging files after testing.
4. Run `make release-check`, physical host install and upgrade, network enforcement, concurrent polling and SQL performance tests. Measure database I/O, query latency and lock contention with real workloads.
5. Continue security hardening, agent confinement, managed GPU lifecycle, MCP OAuth and approval, and release provenance. HA is a separate milestone.

The identity encryption key is stored beside the local `STATE_FILE` anchor even for PostgreSQL. See [identity security](identity-security.md). Older plaintext credential databases are not supported.
