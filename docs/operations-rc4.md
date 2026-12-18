# Tunnelbun V22 — RC4 operational handoff

**Staging only.** This is a continuation of Tunnelbun V21 RC3 and not a security certification. The release is `0.22.0-rc.4`, build ID `4c857ef85220821a` for the tested source. No existing host or GitHub repository was modified.

## What changed

- Shared layout, authentication and consent pages, embedded handbook, agent onboarding, brand favicon and Bun assets, product-facing API description, responsive light/dark token palette and introductory README now use Tunnelbun. Native server forms and the existing optional RTC script remain intact. Brand assets are embedded, same-origin and explicitly allowlisted; arbitrary templates cannot be fetched through the brand route. Dashboard responses carry `X-Robots-Tag: noindex, nofollow` (not a substitute for authentication).
- Corrected the stale embedded network guide: restricted service-level ACLs are available on eligible fresh networks, but live enforcement has not been validated. Other readiness and security caveats are retained.
- The controller checks both registries under their existing process locks before opening either registry or creating a local CA. A missing registry with its counterpart present, a missing pair with an initialization marker, and inconsistent native CA/registry state now stop startup with an actionable recovery error. A healthy existing installation automatically adopts a private `STATE_FILE.initialized` marker after both registries load successfully. Standard encrypted backups carry the marker if present; older snapshots without it remain acceptable. The marker is a versioned recovery indicator, not a transaction log, authenticated manifest or tamper-proof sentinel.
- Tests cover fresh/legacy/missing/symlink/unknown-version startup states, static asset access, and marker backup/restore. A new real-process upgrade harness exercises an actual RC3 controller and RC4 binary without root privileges.

## Compatibility inventory

| Category | Decision |
|---|---|
| Product name, visual style, documentation | Tunnelbun. Historical command examples use current naming. |
| CLI, Go module, binaries, systemd and installers | Keep `tunnelbun`, `tunnelbunctl`, `module tunnelbun`, all installed units, helpers and downloads unchanged. This prevents broken upgrades, integrations or duplicate services. |
| Persistent state and network configuration | Keep JSON schemas, paths (`/var/lib/tunnelbun`, `/etc/tunnelbun`), existing node keys, `bun0`, firewall names and service account. Marker is an additive file, not a migration or state relocation. |
| Authentication and protocol contracts | Existing issuer URL, CA subject, signing key, cookie names, access groups, bearer tokens, API/MCP paths, `X-Tunnelbun-Access-Policy`, mDNS names and env variables remain unchanged. |
| GitHub and publication | Existing kit includes banner, social preview, description, topics and explicit preview/apply script. No remote rename, publication, topic replacement or domain registration performed. Licence and name clearance remain prerequisites. |

## Upgrade / recovery

1. Stop writers and take the existing encrypted offline controller backup. Verify a staged restore. Separately back up root-protected managed agent credentials and any custom configuration.
2. Extract RC4 into a trusted checkout. Use `make upgrade` and `make doctor` for the standard installed layout; for a foreground controller, build and restart it using the same paths and origin. Do not uninstall or re-enrol.
3. Confirm build IDs, existing accounts, devices and policies. Check actual WireGuard handshakes, access rules, DNS and selected workloads before relying on the installation.

If startup reports inconsistent state, **do not remove the marker or bootstrap a replacement identity**. Stop services, preserve the damaged files for investigation, and restore a matching network registry, identity registry, CA and configuration from one verified snapshot. Keep the marker with the restored data if present. If first bootstrap failed before all registries existed, it now fails closed; after determining no identity or devices were ever issued, an operator may explicitly use a separate empty state directory for a new installation. Adding native local TLS to an existing HTTP-only development registry without a CA is not automatic; explicitly provision/restore trust material or use a new disposable installation. Complete loss of every marker, registry and CA is indistinguishable from a fresh setup if the bootstrap credential is provided. Misconfigured paths to wholly new directories remain an operator risk.

Rollback: stop writers; restore a consistent verified pre-upgrade snapshot and previous binaries/configuration if necessary. Prefer the matching RC3 release; never downgrade to a controller that cannot understand active restricted policies. RC3 does not enforce the new marker, so downgrading removes this startup protection. Do not delete or reset live state merely to revert the visual changes. No transactional package rollback has been implemented.

## Verification evidence

Environment: Go 1.23.2, Linux amd64, Node.js, Python, GnuPG. The production toolchain must be a supported patched release.

| Check | Result |
|---|---|
| `make test-all` | PASS: native controller and agent, AMD64/ARM64 Linux agent bundles, full race-enabled Go suite, Go vet, 36 Python tests, RTC JavaScript syntax and mocked permission/signaling recovery. |
| Real-process `python3 tests/upgrade_smoke.py --old /path/to/rc3/tunnelbun --new bin/tunnelbun` | PASS using original supplied source compiled separately. RC3 account login, signing JWKS and OIDC discovery unchanged; legacy device token and config continue working (excluding expected version field); identity file byte-for-byte preserved; state-loss refusal and 14 branded authenticated HTTP routes checked. HTTP loopback only, not native TLS or systemd. |
| Fresh disposable RC4 startup | PASS using loopback; marker created and login page returned. |
| Brand token contrast | Source-token pairs checked: normal-text pairs above 4.5:1, control borders against surface 3.95:1 light / 4.70:1 dark. Not a rendered WCAG audit. |
| `make security-check` | BLOCKED: `go mod verify` passed; `govulncheck` unavailable. Release gate failed. |
| Chromium no-JS smoke | BLOCKED: `net::ERR_BLOCKED_BY_ADMINISTRATOR` navigating to the local controller. No screenshots or verified responsive rendering. No attempt to evade browser policy. |
| Physical Linux networking, GPU, native TLS upgrade, systemd and disaster recovery drill | NOT RUN. Source/unit tests cannot establish these live security properties. |

The preliminary baseline race tests completed; its subsequent vet was interrupted by edits in progress. The final complete verification run above supersedes that non-isolated baseline attempt. No real uninstall was invoked; the Python uninstall tests use disposable test fixtures.

## Focused engineering review / remaining risks

| Priority | Finding / next acceptance gate |
|---|---|
| P0 | `internal/core/core.go` and `internal/identity/store.go`: independent atomic JSON snapshots remain separate commit domains. Crash-safe cross-registry changes, SQLite schema/constraints, migration and rollback are still required. New guard addresses absence, not inconsistent-but-present snapshots. |
| P0 | `internal/identity/http.go`: sessions, authorization codes, rate windows and access tokens are memory-local; single signing key in registry. Implement TOTP and recovery, session inventory/revocation, rolling key overlap, strict OIDC conformance and abuse testing. Current username/global throttling is bounded but can be used to temporarily deny legitimate login; review per-source and account controls. |
| P0 | `internal/agent/firewall.go`, `internal/core/access.go`, `cmd/tunnelbunctl/agent_vpn.py`: inspect live restricted gateway forwarding, DNS special allowance, connection tracking on revocation, source-address spoofing and host namespace escape. Central policy only acts where the managed gateway is traversed. Never claim filesystem/IPC sandbox or guaranteed VPN confinement on source tests alone. |
| P0 | Managed GPU workloads remain unsupported; provide per-workload device assignment and driver checks without relaxing CPU-only isolation. Validate on actual NVIDIA hardware. |
| P0/P1 | Dashboard manages enrolment/config but not arbitrary remote processes. Introduce typed desired-state records and authenticated host reconciliation; lifecycle, health, logs, credential rotation and rollback without remote shell execution. |
| P1 | Independent automation service identities, MCP OAuth and independently authorised human approvals remain outstanding. Existing scoped keys stay compatible. |
| P1 | Durable external audit, OpenTelemetry, HA, backup schedule/retention, signed provenance, dependency/OS scan and interoperability remain outstanding. |

## Brand acceptance review

Implemented: shared token layer; embedded product icon and mascots; favicon; branded sign-in, layout and public titles; README/banner; GitHub metadata kit; existing authentication, CSRF, API identifiers and server-rendered forms retained; upgrade test for legacy identity and enrolled device. Partial: full consumer workflow redesign, template consolidation (authentication templates are still separate), navigation wording and all advanced error paths. Existing technical workflows deliberately remain functional. Unverified: 320/375/768/1280px rendering, dark/light rendered contrast, keyboard/zoom, accessibility of all pages and mobile/Android flows. Manual GitHub metadata and licence/name/domain review remain outstanding. No production readiness claim.
