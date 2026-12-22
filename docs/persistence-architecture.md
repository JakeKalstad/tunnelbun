# Persistence architecture — observation separation

> **Current persistence status:** schema 5 relational SQLite/PostgreSQL is now the sole controller storage architecture. Legacy persistence descriptions below are historical; use [current database operations](dual-database.md) for setup and verification gates. No legacy migration is planned.

Durable network and identity configuration remains in the existing SQLite snapshot registries. The audit history remains in its independent relational table. This increment deliberately does not migrate the database schema or claim full normalisation.

Execution host heartbeats, reported workload process state, resource metadata and physical GPU metrics are held in a bounded process-local cache (existing limits of 128 hosts and 64 workloads per host). Device contact timestamps are likewise process-local. A restart reports unknown contact until fresh authenticated observations arrive; desired workload state, generation and revision remain durable. No periodic checkpoint is implemented yet. Historical observations in old snapshots are ignored on read.

Host polls only persist changes to workload membership or generation. Incomplete inventories preserve desired state for omitted workloads and immediately mark them unknown. Only a complete inventory may remove absent workloads. The host reports completeness only when all locally approved workloads were inspected successfully. A persistence failure prevents publishing new inventory or returning commands for that inventory. Revoked host observations are discarded.

Peer configuration uses a lazily built network-to-device index invalidated on configuration mutations. Gateway-routed clients look up their gateway directly. Existing authorisation and revocation checks remain in place.

Regression coverage counts registry writes: 100 stable host polls and 100 device config requests produce zero registry writes. Tests also cover missing reports, restart, failed commits and complete inventory removal.

## Next increments

- Normalise hosts, workloads, devices and identity entities into relational tables, using transactional migrations and constraints.
- Separate audit ingestion from snapshot parsing; preserve atomicity with security mutations.
- Add optional bounded telemetry export/checkpoints if historical observation data is required.
- Benchmark lock contention and SQLite throughput with representative concurrent workloads.
- Add PostgreSQL only after storage contracts and transaction semantics are established.

## Phase 2 — relational execution host storage

Schema 3 moves execution hosts and workloads into authoritative separate SQLite tables. Each host has a primary key; each workload has a composite host/name primary key and a cascading foreign key. Individual records still contain JSON payloads rather than fully typed columns. The remaining network and identity snapshots retain their existing storage contracts. Audit history and configuration changes remain in the same transaction.

Schema 1 and 2 databases are migrated on controller open, with the host migration committed atomically. Back up the controller offline before upgrading. Older binaries cannot open schema 3; restore a pre-upgrade backup to downgrade. New installations create schema 3 automatically. Backup verification accepts schemas 1–3 and checks foreign keys for schema 3.

Host and workload rows are compared using canonical JSON object ordering; unchanged rows are not updated. Temporary staging tables live in memory. The existing store interface still serializes the complete candidate registry and stages the entire host inventory on durable changes; this is not yet an entity-level repository API. Stable polling remains write-free from phase 1. Device/network and identity normalization, audit ingestion optimization, online backups and PostgreSQL remain outstanding.

Verification: full standard Go suite passed; native builds and both agent bundles built; Python regression suite ran 52 tests (51 passed, one environment skip). Regression tests exercise schema-2 migration, round-trip preservation, unchanged-row write prevention, rollback and cascading deletion. Existing web templates were unchanged. No live infrastructure or full race suite verification in this pass.
