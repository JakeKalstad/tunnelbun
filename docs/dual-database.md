# Database, backup and disaster recovery

[Handbook](README.md) · [Operations](operations.md) · [Identity](identity-security.md)

> **Before you start:** a trusted administrator, private encrypted storage, and an isolated recovery target. Done when the recovered installation permits expected login and device access without resurrecting revoked credentials.

Schema 5 relational SQLite is the default. PostgreSQL is selectable.
Tunnelbun is a single-controller deployment; a PostgreSQL database is not
a multi-controller/HA configuration. Legacy JSON, snapshot storage and
unencrypted developmental identity state are unsupported. Version 4 → 5
preserves supported relational state and expands automation scope validation;
older controllers refuse schema 5. Never downgrade against upgraded state.

## Select storage

The installed default SQLite database is
`/var/lib/tunnelbun/state.sqlite3`. Keep its matching installation marker,
identity encryption key and CA together. An unavailable or inconsistent
database fails startup rather than creating a new identity.

For a fresh PostgreSQL deployment, provision a dedicated empty database
with a restricted role able to create its schema. Put the DSN in a private
0600 regular file, using verified TLS (`sslmode=verify-full`) for remote
connections. Do not put credentials in the command line.

```sh
DATABASE_DRIVER=postgres DATABASE_DSN_FILE=/absolute/path/to/private-dsn make install
```

For checkout-local development, use a separate state anchor:

```sh
umask 077
mkdir -p "$PWD/data-postgres"
export STATE_FILE="$PWD/data-postgres/state.sqlite3"
export DATABASE_DRIVER=postgres
export DATABASE_DSN_FILE=/absolute/path/to/private-dsn
make dev
```

PostgreSQL uses STATE_FILE as the local marker/lock anchor, not a SQLite file.
The installer copies the DSN into private installed state. It does not fall
back to SQLite on connection failure. Do not share state or TLS material
between independent fresh installations. Preserve the configured backend
across upgrades.

Relational storage uses fenced domain transactions, including coordinated
identity/network access changes and audit. An unconfirmed commit can stop
the controller to avoid continuing with stale authorization. Observations
such as current health and usage are not all durable. Keep access to the
controller and database restricted.

## Encrypted backup

For the standard installation, choose an absolute new destination on
trusted encrypted storage. Back up before upgrades or deletion.

```sh
sudo systemctl stop tunnelbun.service
make backup BACKUP=/absolute/path/tunnelbun.gpg
sudo systemctl start tunnelbun.service
```

For an online snapshot of a supported SQLite or PostgreSQL installation:

```sh
make backup-online BACKUP=/absolute/path/tunnelbun-online.gpg
```

Online SQLite uses its backup API; PostgreSQL requires compatible native
tools and matching private DSN. Do not combine online backup with upgrade,
installation or key/CA rotation. Backups are encrypted and refuse to
overwrite an existing archive. They contain controller state, configuration
and key material, not all remote device credentials, external databases,
Kubernetes PVCs or Pipkin files. Manage those separately. Temporary
snapshot and restored files may contain plaintext; protect staging storage
and remove it after review.

## Test restoration

```sh
make restore-check BACKUP=/absolute/path/tunnelbun.gpg NAME=drill
```

For PostgreSQL restore, provision a separate isolated **empty** recovery
database and private recovery DSN, never the live database:

```sh
make restore-postgres BACKUP=/absolute/path/tunnelbun.gpg NAME=pg-drill \
  RECOVERY_DSN_FILE=/absolute/path/private-recovery-dsn
```

Verification/staging doesn't automatically replace live state. The
PostgreSQL listing check alone isn't a full recovery test. A failed
post-commit recovery verification leaves an isolated database to review.

On an isolated recovery host with the controller stopped, restore the
matching staged database, marker, identity key and CA using the documented
service paths/ownership (private modes). Preserve the original installation
and a fresh encrypted pre-cutover backup. Keep recovery services isolated,
use the correct issuer/DSN, and do not start two controllers against shared
state. Validate login, MFA, OIDC/JWKS, CA identity, audit and device config.

Before exposing a restored controller, run the offline
`tunnelbun revoke-restored-credentials --confirm` under its normal service
environment. It rotates signing keys, invalidates human identity versions,
clears recovery code hashes and revokes pending invitations. Reconcile
devices, service and connector credentials, execution hosts, OIDC clients,
passwords and revocations issued since the snapshot separately. Replace
recovery codes using a new authenticator code, rotate affected MFA secrets
and purge relying-party JWKS caches. Old snapshots may resurrect access;
the recovery command cannot infer later revocations.

Only cut over after isolated recovery passes. Record the last recovery
drill and remove plaintext staging. PostgreSQL live restoration and
operational failover remain release gates, not claimed HA.

## Where next?

[Review production gates](production-readiness.md).
