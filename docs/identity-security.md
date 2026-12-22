# Identity and account security

[Handbook](README.md) · [API keys](controller-automation.md) · [Recovery](dual-database.md)

> **Before you start:** an authenticated administrator for account changes. Done when the intended person can sign in with the required factor and removed access is denied.

## Manage people and access

Open **Administration → People & access** for users, groups, OIDC clients
and LDAP import. Grant only necessary groups and network memberships.
Use **Share access** to create an invitation instead of sharing your own
credentials or WireGuard profile. LDAP import is not continuous
deprovisioning: reconcile membership and account termination explicitly.

![Identity and access workspace](assets/screenshots/identity.png)

## Enable MFA

Open **Security**, supply the current password and choose **Set up
authenticator**. Enter the displayed key in a TOTP app (six digits, SHA1,
30 seconds), then confirm with a fresh code. Save the ten single-use recovery
codes offline; they appear once. Sign out and test the new factor.

![Account security before MFA enrollment](assets/screenshots/security.png)

An enrolled administrator can enable **Require MFA for all users** after
reauthentication. Accounts without MFA are restricted to a short enrollment
session; users enroll then sign in again. Changing mandatory policy
invalidates human sessions and keys, not machine/device credentials.
Password reset does not disable MFA. Keep host time synchronized.

## Revoke identity or recover access

On Security, use **Revoke all sessions** with the current password and
factor. This invalidates the account's sessions, pending authorization codes,
opaque OIDC tokens and human-owned automation keys without removing its
authenticator. Account/group changes similarly invalidate affected human
credentials. Independently revoke device VPN, service, execution-host and
connector credentials when retiring them. An offline relying party may accept
an already signed ID token until expiration; purge cached keys when required.

For administrator lockout, on the trusted installed host use
`make reset-password` for password recovery. For offline factor reset,
stop the controller and use its actual service environment:

```sh
sudo systemctl stop tunnelbun.service
sudo systemd-run --wait --pipe --collect -p User=tunnelbun -p Group=tunnelbun \
  -p EnvironmentFile=/etc/tunnelbun/control.env \
  /usr/local/bin/tunnelbun reset-mfa --user USER --confirm
sudo systemctl start tunnelbun.service
```

Replace USER. Enroll again immediately. Mandatory MFA policy remains in
force. These administrative commands must never be exposed through MCP.

## OIDC and key rotation

Use the verified canonical HTTPS issuer and discovery path shown by the
controller. Configure the exact redirect URI, client type and secret where
appropriate. Authorization codes are one-use, PKCE S256 required; there are
no refresh tokens. Opaque-token revocation is available at `/oidc/revoke`
with authenticated client ownership; it is not remote JWT revocation.

For normal signing-key rotation, stop the service and run
`rotate-oidc-key --confirm` under the same service account/environment as the
offline example above, then start it again. The previous public key overlaps
for 24 hours. For compromised keys, use `revoke-oidc-keys --confirm` instead;
purge relying-party JWKS caches and require reauthentication.

Recoverable TOTP seeds and active signing private keys are encrypted with the
installation's private identity key. Backup the key, database, recovery
marker and CA together. Missing/mismatched encryption keys cause startup
failure. Passwords, recovery codes and bearer keys are hashed; the whole
database is not encrypted by these mechanisms. See [database recovery](dual-database.md).

## Where next?

[Review backup and recovery](dual-database.md).
