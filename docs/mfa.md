# Account MFA and recovery

Open **Security** under **Account** in the signed-in navigation (on mobile, expand Navigation). Re-enter your password, select Set up authenticator, and enter the displayed Base32 key in a TOTP app (SHA1, six digits, 30 seconds). Confirm with a fresh code. Save the ten recovery codes offline; they are displayed once. Sign in again using your password and a fresh authenticator code or one recovery code.

Recovery codes contain 128 random bits and are stored only as SHA-256 hashes. Successful TOTP counters and recovery consumption are persisted transactionally. Codes cannot be replayed, including after a controller restart. A one-step clock tolerance is supported. Keep host time synchronized.

Changing MFA or replacing recovery codes requires password and a valid factor, invalidates previous sessions through the identity version, and writes an audit event. Password reset does not disable MFA. Previously issued signed OIDC tokens may remain valid until their expiry at external relying parties.

For administrator lockout, stop the controller and run the installed controller binary with its normal STATE_FILE and BOOTSTRAP_USER environment: `tunnelbun reset-mfa --confirm`. This requires offline state access and records an audit event. Restart and enroll immediately. Do not expose this command through the network API.

Limitations: enrollment is optional until an enrolled administrator enables mandatory MFA, with manual key entry rather than QR codes. TOTP secrets are encrypted in the relational identity database using the local identity encryption key. WebAuthn and additional recovery UX remain outstanding. Restoring an older database can restore previously consumed codes; rotate MFA and recovery codes after disaster recovery.

## Mandatory MFA policy

Sign in as an enrolled administrator, open `/account/security`, supply the current password and a fresh authenticator or recovery code, and select **Require MFA for all users**. The global policy persists in the identity registry. Enabling or disabling it increments every human identity version, revoking existing interactive sessions, unredeemed OIDC codes, opaque OIDC access tokens and human-owned automation keys. Reissue the latter after authenticating. Machine service identities, execution-host credentials and device keys are separate and are not revoked by this policy. Previously signed ID tokens can remain valid at relying parties for their remaining five-minute lifetime.

Password-only accounts receive a ten-minute enrollment session limited to the security page; neither the dashboard nor OIDC authorization accepts it. After confirming the authenticator, save the recovery codes and sign in again. The original OIDC authorization request is not automatically resumed after enrollment; restart the client sign-in flow. Mandatory policy prevents individual MFA removal. The offline administrator reset clears that account's factor but retains the global policy, so the administrator must enroll again. Policy changes require a valid MFA-authenticated administrator session and fresh password and factor.

ID tokens advertise `amr` as `pwd` or `pwd,mfa` according to the session; recovery and TOTP factors are not distinguished in this claim.

## Session revocation and disaster recovery

The current account security page can revoke all human account sessions and
automation keys without removing MFA. A trusted offline administrator can reset
a specific account's MFA with `reset-mfa --user USER --confirm`. For disaster
recovery, use the offline `revoke-restored-credentials --confirm` operation,
followed by credential reconciliation as described in
[enterprise hardening checkpoint 01](enterprise-hardening-01.md). The identity
key encryption implementation is documented in [identity-security.md](identity-security.md),
which supersedes the earlier encryption limitation above.
