# Production readiness — 0.23.0-rc.5

> **Current persistence status:** schema 5 relational SQLite/PostgreSQL is now the sole controller storage architecture. Legacy persistence descriptions below are historical; use [current database operations](dual-database.md) for setup and verification gates. No legacy migration is planned.

The earlier findings below are historical; the RC5 status at the end supersedes earlier storage and signing-key statements.

**Disposition: staging candidate, not approved for unrestricted production.** This is a source review and regression pass of the V18 repository. It is not an independent penetration test or a live deployment certification. Passing automated tests does not prove that no vulnerabilities remain.

## Corrections in this candidate

| Area | Finding and correction |
|---|---|
| Automation authorization | Bind API keys to the issuing identity version; reject legacy keys and stale grants; recheck user and network access on each request; remove grants on network deletion. Identity changes invalidate keys. |
| Request handling | Require JSON, reject null/invalid tool arguments and invalid MCP IDs; distinguish authentication from authorization; negotiate the supported MCP protocol subset; cap concurrency at 16 and rate at 120 requests/minute per key. |
| Device enrolment | Direct authorized enrolment no longer creates disposable invitations before validation. Reduce concurrent access-change races with coordinated locks. |
| Infrastructure reporting | Align the body limit with the intended 64 KiB report limit. |
| Local credentials | Require private, regular state files; reject unsafe profile inputs and read them as the invoking user, not root. Restrict the selected owned profile to mode 0600. |
| Agent runtime | Use a fixed isolated Python interpreter, bounded commands, stricter profile parsing, verified namespace interfaces and routes, and restricted execution privileges. Reject unsafe default/special routes and dangerous primary groups. Report stale runtime state explicitly. |
| Agent onboarding | Preserve selected network and local namespace label across the wizard and sign-in, show actual launch commands and explain the isolation boundary. |
| Uninstall | Refuse destructive reset when isolated agent namespace metadata remains; remove these workloads explicitly first. |
| Release workflow | Add combined build, race, vet, Python and JavaScript checks, and a mandatory Go vulnerability scan gate. |

## Release blockers and acceptance criteria

Severity describes the risk of deploying before verification or remediation, not a confirmed exploit in every case.

| Priority | Area | Remaining work / acceptance criterion |
|---|---|---|
| P0 | Agent trust boundary | Network namespaces are not filesystem, process or Unix-socket sandboxes. Use dedicated OS identities and container/VM confinement for untrusted workloads; test that credentials, host sockets and other agents cannot be accessed. |
| P0 | Network authorization | Implement explicit per-device/service and egress policy with default-deny isolation for agent networks. Verify IPv4/IPv6 forwarding and local-host access, policy changes and revocation. A Home gateway's advertised routes can expose its LAN to enrolled agents. |
| P0 | Identity | Independently assess the native OIDC provider against conformance and abuse cases; implement or integrate MFA, key rotation, account lifecycle and revocation policy before broad exposure. In-memory sessions are not HA; previously issued offline-validated tokens can remain valid until expiry. LDAP import is not continuous deprovisioning. |
| P0 | Secrets and persistence | Encrypted offline backups and verified restoration of state, signing keys, CA and agent configuration; crash-consistent state across registries, directory durability, upgrade rollback. Single-controller JSON stores are not a distributed database. |
| P0 | Supply chain | Supported patched Go toolchain, govulncheck, operating-system and third-party CVE review (including coturn, Docker, k3d and K3s), reviewed dependency versions, signed releases and reproducible build provenance. No scanner result is claimed when the scanner is absent. |
| P0 | Live deployment | Validate installation, restart, upgrade, interruption, reconfiguration, reboot and recovery on disposable real Linux hosts. Check gateway firewall and DNS from actual peers. Verify fail-closed agent networking with live traffic, not just mocked commands. |
| P0 | RTC privacy | Network-scoped room authorization does not guarantee that direct ICE candidates stay inside the VPN. For VPN-only communications, enforce and verify permitted transport paths. Test authenticated TURN allocations, two physical browsers, relay-only text/audio/video and revocation. Existing media may outlive control-plane authorization changes. |
| P0 | Kubernetes | Validate real provisioning, private API reachability, OIDC issuer reachability, TLS and RBAC; prove port 6443 is unavailable from unauthorized interfaces. Pin tested K3s/k3d versions and provide cluster upgrades, backup and recovery before hosting critical workloads. |
| P1 | Automation | Dedicated service identities, finer-grained scopes, key rotation workflow, idempotent mutations, approval workflow for destructive operations, durable audit export, OpenAPI documentation and full MCP interoperability. A confirmation string is not independent human approval. |
| P1 | Agent lifecycle | Persistent systemd workloads, managed local-key enrolment, reboot recovery, configuration reconciliation and explicit stop/revoke controls. Static credentials and gateway polling are not instant revocation guarantees. |
| P1 | Service orchestration | Verify DNS and TURN restart ordering on actual systemd; reconcile changing overlay addresses, repair service definitions safely, monitor health and support rollback. |
| P1 | DNS and discovery | Complete internal device/service records and remote discovery/bootstrap; verify IPv6 and split DNS. DNS filtering is not enforcement against DoH, direct IP connections or alternative resolvers. |
| P1 | Public access | Design public DNS/PKI, trusted proxy handling, rate limits, certificates and network boundaries before exposing any controller or relay to the Internet. The existing private mDNS/native HTTPS deployment and example proxy are not public production ingress. |
| P1 | Operations | Central audit and metrics, capacity/load tests, retention, alerting, disaster recovery objectives and an operator runbook. Per-key limits are local, not distributed DoS protection. |
| P1 | UX | Validate actual desktop/mobile rendering, error recovery and nontechnical agent onboarding with representative users. Add health-driven persistent workload deployment and API-key rotation without requiring manual shell edits. |

## Automated gates

Run from a trusted checkout on a supported Go installation:

```sh
make test-all
make security-check
make release-check
```

`make test-all` builds the controller and native/AMD64/ARM64 agent, runs the full race-enabled Go suite, Go vet, Python unit tests and RTC JavaScript syntax checks. `make security-check` verifies Go modules and requires `govulncheck`; missing tooling is a failure, not a pass. `make release-check` combines these gates but cannot substitute for the live tests below. The Go scanner does not assess the deployed operating system or external binaries. Review scanner results and resolve or explicitly accept findings. Run `node tests/rtc_permission.cjs` for the mocked RTC permission recovery test.

## Live staging gates

Use disposable hosts and test accounts, not a production identity database. Retain an encrypted, access-controlled backup of persistent state and relevant service configurations; stop writers or take a consistent offline snapshot, then prove restoration on a separate host. Never copy CA private keys or node profiles to a public artifact or ordinary log.

- Fresh install, trust the CA explicitly, authenticate, enrol a gateway and two peers, then verify all services and version IDs.
- Start with a fresh RC5 installation; no JSON migration is supported. Test restart, subsequent SQLite-version upgrades and restoration after interruptions.
- Check a restricted agent network using a dedicated unprivileged account. Confirm allowed traffic works; prohibited LAN, host, IPv4/IPv6 Internet and DNS paths fail. Stop the tunnel and check that the process cannot fall back to ordinary networking. Test IPC and host credential access under the additional confinement policy.
- Exercise MCP using actual Hermes and other intended clients: initialization, discovery, read/write scopes, invalid credentials, identity changes, revocation, rate limits and retry semantics. Test direct REST requests as well.
- Create a cluster, test private access from another peer and negative access from the LAN, verify OIDC/RBAC, metrics, backup and recovery, and safe deletion.
- Verify real TURN relay allocations and audio/video/data with two browsers, including Android. Verify transport restrictions, permission failures and disconnect/rejoin behavior.
- Exercise the wizard on desktop/mobile, with missing prerequisites and on repeated setup attempts. Measure latency and resource usage at the expected user/device count and under malformed input.
- Independently review security and record approved deployment boundaries, incident response, patch procedure and rollback criteria before promotion.

## Upgrade notes

This is a release candidate. Test it on staging first. After backing up state, use `make upgrade` and `make doctor`. Existing V18 API keys must be replaced with new scoped keys. Existing valid WireGuard enrolments need not be recreated. If state permissions are rejected, inspect ownership and restrictive mode instead of making files public. The agent profile permission change applies to the selected owned credential file. The new rate and concurrency limits are conservative local defaults, not measured production capacity limits.

No arbitrary remote shell or Docker socket access is added to the controller. No public TURN or general-purpose Internet egress is added. The internal service names and issuer hostname remain unchanged.

## RC2 continuation

See [RC2 operational handoff](operations-rc2.md) for the new persistent workload, local default-deny policy, encrypted offline snapshots, monitoring and remaining gate matrix. The original blockers above still apply where not explicitly closed; no live sandbox or production certification is implied.

## RC3 continuation

[Restricted network access and managed credentials](operations-rc3.md) extends RC2 with opt-in fresh-network gateway ACLs, service credential files, scoped policy inspection, exact static-enrolment retry handling and administrator audit export. These do not close the original production gates: live policy enforcement, stronger agent confinement, identity/service accounts, transactional persistence, signing, vulnerability checks and interoperability remain outstanding. Do not downgrade a controller with active restricted policies.

## RC4 continuation — Tunnelbun

See [RC4 operational handoff](operations-rc4.md) for the integrated brand, compatibility inventory, startup state-loss guard, actual RC3 upgrade fixture and current evidence. Transactional persistence remains P0; the marker is not a database migration or a cross-registry transaction. The full physical deployment, security scan, MFA, GPU, confinement, lifecycle, service identity, durable audit and signed release requirements remain open. Do not treat successful automated checks as production approval.

## RC5 continuation — clean-start persistence and identity

See [RC5 operational handoff](operations-rc5.md). SQLite schema 1 stores both logical registries in one database; initialization is transactional and each registry update commits atomically. The controller requires a supported system SQLite library and CGO; agents remain static Go builds. The existing domain models remain JSON snapshots inside SQLite, not normalized relational tables. Arbitrary multi-registry operations, future schema migrations, HA and live recovery drills are still outstanding. Offline signing-key rotation retains previous public keys for 24 hours; MFA, emergency compromised-key revocation, refresh tokens and OIDC conformance remain open. No live infrastructure gate was waived or marked complete.

## Mandatory MFA and optimization pass

See [MFA](mfa.md) and [engineering review](engineering-review.md). Global MFA enforcement and restricted enrollment sessions are implemented. Live infrastructure tests, passkeys, normalized relational storage and the other explicitly outstanding security and operational gates are not waived.
