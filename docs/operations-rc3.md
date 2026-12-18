# RC3: restricted networks and managed credentials

**Staging only.** This release continues V20 and V21, building on [RC2](operations-rc2.md). It does not close the complete [production readiness checklist](production-readiness.md).

## Restricted networks

Use a separate, **fresh network** for agent workloads. Existing networks retain their original behaviour. A new network requires its own enrolled Linux gateway; the ordinary single-agent guided installer manages one network per host. Use a separate gateway host for the simplest deployment, or explicitly configure a second managed agent with its own state, interface and port. No automatic multi-network gateway provisioning is claimed.

1. Create a network (e.g. `agents`) and assign a trusted managed gateway. Do not advertise IPv4/IPv6 LAN routes or enable discovery. DNS is optional.
2. Upgrade and verify the gateway before enrolling any other devices. Open **Network access**, select the network and enable restricted access by typing its ID. Activation requires a fresh, compatible firewall/tunnel report. It refuses networks with previously enrolled non-gateway devices, even revoked ones, to avoid reusing previously distributed direct-peer configurations.
3. Wait for the current policy revision to be reported as applied. Enrol the agent and inference service as separate devices. Use **Allow a service** to select source, destination, TCP/UDP protocol and port. For example, allow Hermes to reach an inference service over TCP/8000; optionally allow the gateway's own TCP/8443 controller endpoint if that gateway hosts the controller. Gateway DNS is controlled separately by its DNS setting; port 53 on the gateway is not an ordinary service grant. A separate controller that is only reachable via the physical LAN will not automatically become reachable inside this restricted network.
4. For persistent agents also configure the namespace-local `--allow` and `--listen` settings. Both local and gateway policies must permit a flow. Verify from actual devices: allowed service, prohibited ports, reverse-initiated flows, both IP families, prohibited LAN and gateway-host services, DNS and revocation. Existing unrelated firewall chains may still block permitted traffic.

Restricted mode generates exact source/destination address and service-port matches for IPv4 and IPv6, permits matching tracked replies, and denies other forwarding through the mesh interface and new gateway-local ingress. DNS is an explicit network-wide exception when enabled. A gateway may initiate host traffic; its administrator and services are trusted. The policy applies to traffic carried by the gateway; it is not a general host firewall, Internet egress policy or prevention of independent external connections made by non-isolated devices. No live nftables packet test has been performed in this environment.

The controller persists restrictions even if the gateway is revoked, refuses direct-peer fallback and denies restricted gateway configuration to legacy agents that do not advertise the supported policy protocol. Configuration changes and revocation take effect on the next successful sync, not instantaneously. Older controllers do not understand the policy and can silently discard it; **never downgrade while restricted networks exist**. Stop affected workloads and use a verified offline backup and a deliberate recovery procedure if rolling back. To replace a lost gateway, revoke it, enrol and assign a fresh managed gateway without LAN routes, verify the new policy revision, and regenerate static client profiles for the changed gateway key. Do not disable isolation as a recovery shortcut. Once a populated network's restrictions are disabled, reactivation requires a fresh network.

## Runtime credentials

Managed services can now receive individual credential files using systemd `LoadCredential=`. This is an opt-in file-based interface for runtimes supporting credentials from files. The service runs with a dynamic Linux identity; the launcher preserves the `CREDENTIALS_DIRECTORY` path, not secret values. The invoking operator's source must be a private, owned regular file (no symlink or hardlink; 1–65536 bytes). Tunnelbun copies it to a root-owned private directory, never interpolates its contents into unit files, and does not send it to the controller. The persistent copy is **plaintext at rest**; use protected host storage and a separate encrypted backup. The application can read its own credential and may itself log or transmit it; use a scoped, revocable credential. This is not a secret manager or a GPU-enabled runtime.

Example, on a trusted agent host after downloading a VPN profile:

```sh
# Prepare an owned 0600 credential file using your preferred secret manager.
sudo tunnelbunctl agent-vpn deploy research auto \
  --allow 10.203.2.1/32 \
  --credential mcp_token="$HOME/.config/research/mcp-token" \
  -- /opt/research/bin/agent
```

Use the actual allowed address and runtime. The runtime reads `mcp_token` beneath `$CREDENTIALS_DIRECTORY`. Hermes and vLLM adapters are not automatically installed/configured. The runtime must consume the file directly or use a trusted local adapter; do not put token values into prompts or command-line arguments. To rotate a previously configured credential:

```sh
sudo tunnelbunctl agent-vpn rotate-credential research mcp_token "$HOME/.config/research/new-token"
sudo tunnelbunctl agent-vpn restart research
```

The copy is replaced atomically; the running process retains the old credential until restarted. Revoke the old upstream credential separately. Credentials are removed with local workload destruction; application data remains in the service's state directory. Existing RC2 workloads without configured credentials are unchanged; adding new credential names to existing units is not supported by rotation. The source file remains under the operator's control. Verify actual service access and isolation under systemd before production.

## Automation and audit

`access_policy` is available via REST and MCP to keys scoped to the network. It returns only the network's own rule configuration; policy mutations are deliberately restricted to the signed-in administrator UI and CSRF protection. An exact `enroll_device` retry with the same owner, network, case-sensitive name and public key returns the same active static device and current public peer configuration when gateway readiness permits; revoked devices and other owners cannot be recovered this way. A repeated authorized static revocation succeeds without issuing a second revocation event. This is limited mutation retry handling, not a general idempotency-key store.

Administrators can download `/audit/export` as JSON containing the bounded network and identity event histories. It does not export registry secrets and is not an immutable or tamper-evident audit log. Retention is the existing bounded registry retention; export to trusted external storage for longer retention.

## Upgrade and remaining gates

Take an encrypted offline backup and restart the service after the backup attempt. Upgrade the controller and gateway together using `make upgrade`, then run `make doctor`. Existing networks and RC2 automation grants stay compatible. No production deployment or broad public exposure is approved. No application credentials are included in the release archive.

| Area | RC3 advancement | Remaining |
|---|---|---|
| V20 policy | Opt-in, centrally configured gateway service grants and local namespace policies | Actual kernel firewall and policy-revocation tests; general egress, multi-gateway, full sandbox/IPC review |
| V20 lifecycle | Named credentials, explicit rotation/restart | GPU device allowlisting and runtime compatibility, controller-managed lifecycle, independent service identities |
| V21 operations | Existing encrypted backup, scoped metrics, event export, limited retry-safe mutations | Transactional persistence, migration and rollback, HA, actual disaster recovery, durable external audit/alerting |
| V22 validation | Expanded unit/HTTP/regression checks | Vulnerability scanner, patched Go, signed release process, physical systemd/namespace/RTC/TURN/Kubernetes and OIDC/MCP tests, load and penetration review |
| 1.0 | Not approved | Complete mandatory gates on the actual deployment targets |

Run `make release-check`. Missing `govulncheck` is a failing gate. `make test-all` now runs both RTC JavaScript syntax and mocked permission recovery. Complete live tests with disposable credentials and hosts before enabling production isolation. Do not confuse a gateway health report, syntax test or successful compilation with proof of traffic enforcement.

## RC3 verification record

The final code revision passed `go test -race ./...`, `go vet ./...`, native controller and agent builds, AMD64/ARM64 agent bundles, all 35 Python regression tests, RTC JavaScript syntax and mocked media/signaling recovery, and `go mod verify`. A preliminary Python run failed because the checkout binaries had not yet been built; the full run after building passed. Tests include policy persistence, legacy gateway rejection, scoped inspection, restricted-mode fail-closed gateway revocation, IPv4/IPv6 rule generation, cross-network denial, exact enrollment retry, non-admin audit/policy denial and credential option/unit generation. These are automated source/HTTP/mock checks; actual `nftables` enforcement, systemd credential visibility, gateway recovery and GPU workloads were not tested. The compiler was Go 1.23.2 and the vulnerability scanner was unavailable; `make security-check` returned failure as designed. Release signatures and full database migration remain unimplemented. A SHA-256 checksum identifies the source archive but is not a cryptographic publisher signature.
