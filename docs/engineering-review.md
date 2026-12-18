# Engineering review — final P0 MFA policy and initial optimization

Scope: static inspection of authentication/session and invitation flows, OIDC, controller routing, REST/MCP authorization, SQLite and audit writes, execution-host polling, managed runtime confinement, telemetry, and build/release gates. This is a focused source review, not a comprehensive security audit or a load test. No physical GPU, firewall, systemd or browser verification was performed.

## Changes delivered

- Persist global mandatory MFA policy; only an enrolled administrator with a valid session and fresh password and factor can change it.
- Limit unenrolled password-authenticated users to enrollment; enforce policy at ordinary session authorization, OIDC token exchange and userinfo. Preserve policy during offline reset. Version all users on policy changes to revoke human-owned credentials. Already signed ID tokens remain valid at external relying parties until expiry.
- Record authentication methods in OIDC ID tokens; cap standalone identity form body sizes; permit CSRF-protected sign-out from enrollment.
- Replace JSON marshal/unmarshal during identity transaction cloning with explicit copies of all mutable maps and nested slices. Durable registry serialization remains unchanged; failed candidates cannot mutate committed state.
- Preserve all files under internal/control/web without formatting changes; edit the existing account-security template locally only.

## Findings and next work (not represented as fixed)

| Priority | Evidence / location | Impact and proposed engineering work |
|---|---|---|
| P0 verification | cmd/tunnelbunctl/agent_vpn.py: restrict_worker_filesystem, managed_units | Landlock allows broad runtime trees and read-only /proc and /sys; device-node permission alone does not prove adversarial GPU isolation. AF_UNIX restrictions can break vLLM/Python IPC. Validate actual kernel/systemd behavior, shared-memory IPC, credentials and network leaks; use dedicated hosts/VMs for mutually untrusted GPU tenants. |
| P0 verification | internal/agent/firewall.go and restricted access control | Negative live traffic tests are required, including existing connections, gateway outages and IPv6. Generated-rule tests do not prove deployed enforcement. |
| P0/P1 | internal/identity/store.go, mfa.go | TOTP secrets are recoverable from the private registry. Implement separate secret encryption/key lifecycle and verified recovery procedures; add WebAuthn if appropriate. |
| P1 | internal/identity/http.go | Global fixed-window login/security action rate limits allow a noisy client to exhaust shared capacity. Retain KDF concurrency limit; add bounded per-account and trustworthy source budgets, monitoring, and tests. |
| P1 | internal/identity/http.go | Authorization codes, sessions and opaque tokens are process-local. OIDC signed tokens cannot be instantly revoked at independent relying parties. Add session inventory/revocation, conformance tests, refresh-token rotation and clear external revocation semantics. |
| P1 | internal/core/workloads.go, deploy/execution-host.py | A transient inspection failure omits a workload, causing the controller to replace its inventory and lose that workload's desired state; add explicit complete/partial inventory reporting and durable acknowledgements. Host revocation prevents future polls but does not stop running local jobs. |
| P1 | internal/core/workloads.go, internal/persistence/sqlite.go | Each host poll clones and persists the full network registry, including heartbeat and GPU telemetry. Split desired state from ephemeral observations and batch persistence. Do not weaken authorization or revision checks to optimize this path. |
| P1 | internal/core/core.go: configLocked | Peer configuration generation scans all nodes under the store lock; heartbeat persistence clones the whole network registry. Index by network and benchmark realistic concurrent polling before changing storage. |
| P1 | internal/persistence/sqlite.go: Registry.Save, archiveAudit | Registry writes encode full snapshots and reparse audit history even for non-audit changes. Separate normalized audit and hot state writes within one transaction; measure write amplification and SQLite lock time. |
| P1 | internal/control/automation.go | Existing human-owned REST/MCP bearer keys are version-scoped; machine identities are read-only. Complete MCP OAuth, scoped mutations, approval and revocation UX before broadening machine permissions. |
| P1 | internal/telemetry | Traces are bounded best-effort local export, not distributed tracing or lossless auditing. Add collector integration tests, metrics, context propagation and alerting. |
| P1 | deploy/scheduled-backup.py and .github/workflows | Offline backup scheduler cannot back up a running controller; release attestations require actual CI verification. Implement supported online snapshot and recovery drills. |
| P2 | internal/persistence | PostgreSQL and HA are not implemented. Normalize entities and design coordination/fencing before introducing multiple writers. |

## Synthetic optimization benchmark

`go test ./internal/identity -run '^$' -bench BenchmarkIdentitySnapshotCopy -benchtime=300ms -benchmem`

Fixture: 100 users, 1000 audit records. One local run on Linux amd64, Go 1.23.2.

| Copy method | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| JSON round trip | 12224137 | 414066 | 1915 |
| Explicit deep copy | 392257 | 108696 | 305 |

This measures candidate cloning alone, not login latency, KDF, SQLite writes or production throughput. Reproduce on deployment hardware and use realistic identities/audit data. Keep transactional persistence and replay protection intact.
