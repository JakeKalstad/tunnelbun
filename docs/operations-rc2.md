# RC2 operational handoff

**Staging only.** RC2 advances V20 agent lifecycle and parts of V21 recovery and monitoring. It does not meet all V19 production gates. Do not promote merely because tests pass.

## Backup and recovery

The standard installed mDNS/HTTPS controller now supports a passphrase-encrypted offline snapshot using GnuPG AES256. Install `gnupg` on the trusted host. Choose an absolute destination on protected storage. The controller must be stopped: the tool takes both state locks and refuses concurrent controller writers. The encrypted archive contains the two JSON registries, private CA authority and public CA, controller environment file, and optional TURN controller/configuration files. It does not include gateway/agent keys, service overrides, workload data, external TLS keys, cluster data or custom state paths. Back these up separately using an approved recovery process. Suspend unrelated config writers during the snapshot. This is not distributed transactional storage.

```bash
sudo systemctl stop tunnelbun
make backup BACKUP=/secure-storage/tunnelbun-rc2.gpg
# Always restart the controller after the offline backup attempt.
sudo systemctl start tunnelbun
make restore-check BACKUP=/secure-storage/tunnelbun-rc2.gpg NAME=restore-drill
```

Passphrases are entered on a terminal, not passed in process arguments or environment. Use a strong independent passphrase and retain it separately. Existing backups are never overwritten. A failed decryption or archive validation does not publish the staged tree. `restore-check` extracts authenticated content into `/var/lib/tunnelbun-restore/restore-drill` with restrictive permissions, checks required files and JSON structure, and never modifies the live service. That staging directory contains **plaintext secrets**; protect it and remove it when the test is finished. It is not a successful live recovery test: restore the files on an isolated replacement host with correct service-account ownership, verify CA fingerprint, issuer, users and devices before promotion. Reissue or revoke credentials that may have been compromised; restoring old state may restore previously revoked credentials. Do not run two controllers against the same identity and registry snapshot simultaneously. A separately tested complete restore/rollback runbook is still required.

## Milestone status

| Milestone | RC2 progress | Remaining release blockers |
|---|---|---|
| V20 | Persistent CPU workload, systemd dynamic user, namespace-local deny-by-default policy, explicit local lifecycle commands, onboarding instructions | Real reboot/failure tests, GPU and secret provisioning, gateway-enforced ACLs, controller-managed lifecycle, independent service identities and stronger VM/container confinement |
| V21 | Directory sync after registry rename, encrypted offline standard controller backup and staged verification, authenticated OpenAPI/metrics | Cross-registry transaction model, database migrations/HA, complete live restoration and rollback, durable audit/alerts/tracing |
| V22 | New policy, scope and encrypted snapshot regression tests | Live kernel/systemd, firewall, Android RTC/TURN, K3s and OIDC/MCP interoperability, load testing, patched toolchain, vulnerability scans and independent security review |
| 1.0 | Not approved | Complete and sign off all mandatory gates in production-readiness.md |

## Live acceptance tests (disposable hosts)

Use a dedicated test user, separate VPN profile, and no real credentials. After `agent-vpn deploy`, inspect both `tunnelbun-agent-net-NAME.service` and `tunnelbun-agent-work-NAME.service`. Confirm the main workload PID's `/proc/PID/ns/net` inode matches `/run/netns/bunagent-NAME`, differs from the host, and contains only `lo` and `wg0`; inspect `/proc/PID/status` for a non-root UID, `CapEff`/`CapBnd` zero and `NoNewPrivs: 1`. Confirm the service cannot read host home directories or reach host Docker/systemd sockets, and that its persistent application state survives restart. Verify the actual application runs with its expected CPU resources. Test permitted mesh peers and listener port; test prohibited VPN/LAN/Internet IPv4 and IPv6 destinations, alternative DNS, and tunnel interruption; validate local policy with `managed-status`. Verify boot restoration, stop/disabling, restart, destruction and separate device revocation. Test runtime errors without weakening the policy. On failure do not bypass confinement to make the workload start. Repeat under realistic runtime and load.

Run `make test-all`, `make security-check`, and complete the existing live staging gates. Missing scanner or untested kernel features are blockers, not a pass. CPU-only managed mode is deliberately conservative. No public ingress, HA, full sandbox certification or production release is claimed.

## RC2 verification record

Native controller and agent builds and both Linux architecture bundles completed with Go 1.23.2. The ordinary Go suite and `go vet` passed, 34 Python regression tests passed (including an actual GnuPG encrypted backup/restore round trip and truncated ciphertext rejection), and RTC JavaScript syntax and mocked permission recovery passed. The final full race suite was interrupted by the execution limit; it is not a passing gate. `go mod verify` passed but `govulncheck` was not installed, so `make security-check` failed as intended. The environment also lacks nftables and denies network namespace creation; live systemd, GPU and network policy tests remain unverified. The last source change blocked reuse of a retired managed-workload name if its application data remains; the final builds and focused managed-agent tests passed after that change. Use a supported patched Go toolchain and repeat all gates on your actual deployment targets.
