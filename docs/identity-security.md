# Identity credential security

## Installation and recovery

The relational controller generates a random 32-byte key at initial installation and stores it in `<STATE_FILE>.identity-key` (0600). This is a JSON-encoded base64 key, not a password. The standard installed path is `/var/lib/tunnelbun/state.sqlite3.identity-key`. PostgreSQL uses the same local anchor convention. The controller encrypts recoverable MFA TOTP seeds and active RSA signing private keys with AES-256-GCM, a random nonce, and authenticated purpose/entity identifiers before writing SQL rows. Passwords, recovery codes and hashed bearer credentials are not reversibly encrypted. Retired signing public keys remain public.

Do not copy this key into source archives, logs or database-only snapshots. Protect the controller state directory and independent backups. Missing, malformed, publicly readable or incorrect keys cause startup to fail; do not generate a replacement for an existing database. No migration is provided: use a fresh development directory for any earlier unencrypted database. The schema number remains 4, but plaintext credentials are rejected.

Encrypted controller backups include the matching key, installation marker and CA. Restore these together with the database. The backup checker validates key format, not whether the key decrypts the actual credentials; validate by starting an isolated restored controller and checking login, MFA and signing. Use private encrypted staging storage. A database-only compromise does not expose these encrypted fields, but compromise of both key and database, or the live controller, does. Encryption-key rotation is not implemented. In case of suspected exposure, treat credentials as compromised, revoke signing keys and reset affected MFA enrollment; recreate development installations as necessary.

## Signing key lifecycle

For ordinary rotation, stop the controller and run `rotate-oidc-key --confirm` with the same state, database settings and active administrator (`BOOTSTRAP_USER`). The previous public key remains available for 24 hours. For compromised signing keys use `revoke-oidc-keys --confirm` instead. Emergency rotation atomically installs a new signing key and removes all retired verification keys. Installed service example:

```sh
sudo systemctl stop tunnelbun.service
sudo systemd-run --wait --pipe --collect -p User=tunnelbun -p Group=tunnelbun \
  -p EnvironmentFile=/etc/tunnelbun/control.env \
  /usr/local/bin/tunnelbun revoke-oidc-keys --confirm
sudo systemctl start tunnelbun.service
```

Purge relying-party JWKS caches and require reauthentication. Already issued JWTs can still validate against cached old public keys; external offline validation cannot be remotely revoked. Restart clears local in-memory sessions, pending authorization codes and opaque access tokens. Preserve encrypted backups securely; older backups may contain old signing keys.

## OAuth protocol

Discovery advertises `/oidc/revoke` and issuer identification (`iss`) in authorization responses. Revocation accepts POST form encoding with `token` and public `client_id`, or confidential client authentication using HTTP Basic or body credentials, never both. Unknown or foreign-client tokens return 200 without revealing existence or changing another client's tokens. Malformed forms are rejected; authenticated clients may revoke their own opaque access tokens. This is not JWT revocation. No refresh tokens are issued. Consent is bound to the same authenticated browser session, user version and authentication context; authorization codes remain one-use and PKCE S256 is required.

## Operator verification

1. Build the standard driver-linked controller; run `make test` and `make vet`.
2. Start a fresh SQLite and PostgreSQL installation; verify encrypted `tb1:` envelopes for active signing keys and enrolled TOTP seeds. Never print plaintext credentials.
3. Restart, verify MFA and an OIDC authorization flow. Verify an isolated copy refuses a missing or incorrect key.
4. Exercise ordinary and emergency signing-key rotation, and check relying-party cache invalidation.
5. Test both client authentication methods, cross-client revocation and invalidated access tokens.
6. Restore an encrypted backup into isolated state, verify matching key and successful MFA/OIDC. Perform independent OIDC interoperability and security testing before production.
