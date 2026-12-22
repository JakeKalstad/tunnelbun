# Production readiness

[Handbook](README.md) · [Acceptance](user-acceptance.md) · [Operations](operations.md)

**Disposition: staging release candidate, not approved for unrestricted
production.** Implemented controls and fixture regressions are not external
certifications. Release only after the following gates have independently
recorded evidence on the intended host and devices.

## Release gate checklist

| Gate | Required evidence |
|---|---|
| Source regression | Controller-only suite passes; integrated Pipkin suite when shipping that integration; real Chromium navigation. |
| Network fail-closed | Real WireGuard IPv4/IPv6 traffic denied after revocation, restrictions, controller outage and stopped/killed/hung agent. Verify already established streams, denied peers and recovery. |
| Runtime confinement | Restart/reboot on actual Linux systemd with real nftables, Landlock, cgroup, IPC and GPU controls; no unauthorized filesystem/socket/device/credential access. |
| Identity | MFA policy, recovery/revoke, OIDC relying-party interoperability and JWKS cache rotation; no unauthorized REST/MCP scope or expired credentials accepted. |
| Backup/restore | Real encrypted SQLite and PostgreSQL staged restore, reconciled credentials, identity key and CA; rollback/cutover drill. |
| Kubernetes and private AI | GPU preparation/recovery on target versions, live model download/inference, connection repair, RBAC, CNI enforcement, standard PVC replacement, strict no-swap and retirement; scoped access and cleanup. |
| Automation | External MCP client tests, API/UI parity for supported operations, audit failure behavior, least privilege, stop/revoke and independent client approval for mutations. |
| DNS and communications | Real IPv4/IPv6 devices, split DNS/mDNS/LTE checks; two physical browsers with relay-only RTC audio/video, revocation and denial. |
| Capacity | Record latency, errors, CPU/RAM, storage and recovery at intended counts under real traffic; no fixture-only capacity claim. |
| Supply chain | Supported toolchain and reviewed dependencies/OS/images; signed artifacts, provenance, vulnerability scans and independent security review. |

## Automated checks

```sh
make test-tunnelbun-user
make test-tunnelbun-user PROFILE=browser
make security-tools
make release-check
make scale-check COUNTS=100,1000,5000 CONCURRENCY=32 TRANSPORT=tcp
```

Scale checks simulate configured counts and report outcomes; they do not
establish physical device/host performance. Run live fail-closed lease test
on a disposable supported Linux host with privileges:

```sh
sudo env "PATH=$PATH" TUNNELBUN_LIVE_NETWORK_TEST=1 \
  go test -count=1 -run TestLiveMeshLease -v ./internal/agent
```

No production credentials or data should enter test fixtures. Missing
scanner, required test or hardware is a blocker, not a passing result.

## Candidate signing and review

The release workflow produces candidates with checksums and attestation;
protect release tags and require approval for the `enterprise-release`
environment. Verify each artifact's provenance against the intended
repository and workflow. For a separately trusted GPG release key:

```sh
./deploy/sign-release.sh ./bin FULL_SIGNING_KEY_FINGERPRINT
./deploy/verify-release.sh ./bin /trusted/release-key.asc FULL_EXPECTED_FINGERPRINT
```

Use the actual fingerprint and independent distribution of the trusted
public key. A digest pin or signature is not a vulnerability scan.
Review OS packages, GPU drivers, runtime images, Docker, Minikube/k3d and
coturn as well as Go dependencies. Obtain independent security review and
resolve findings before promotion.

## Explicit remaining boundaries

- Single-controller relational persistence; no HA/failover claim.
- Restricted network/managed runtime controls do not imply hostile-tenant or GPU hardware isolation; static peers have different revocation behavior.
- Strict ZDR requires live host/CNI/inference/cleanup evidence; backups, external services and arbitrary runtime behavior are separate.
- No arbitrary remote shell, API-driven privileged host setup, full MCP OAuth/approval or complete desktop UX parity.
- Private mDNS/TLS is not public internet ingress or automatic NAT traversal; RTC paths need verification.

The UX-31 correction resolves the reported stale schema assertion, simulated
storage/readiness fixture contract and live-path uninstall test coupling.
Focused standard/ZDR launcher and uninstall fixture tests passed in the
development environment. The full production acceptance run remains to be
verified on the intended host. Continue to treat blocked or skipped live
gates as incomplete.
