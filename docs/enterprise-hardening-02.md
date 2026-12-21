# Enterprise hardening — checkpoint 02

This updates checkpoint 01 without a database migration. It is a source
release candidate; the release, operational and independent-review gates
are not a claim of enterprise certification.

## 2. Release signing, vulnerability scanning and independent review

From a trusted checkout with a supported patched Go toolchain, Node.js,
Python 3, GnuPG and the usual build dependencies:

```sh
make security-tools
export PATH="$(go env GOPATH)/bin:$PATH"
make release-check
```

The gate runs race tests, vet, deployment/SQL/RTC smoke tests, module
verification, pinned govulncheck source scans and binary scans of the
controller, local agent and both architecture bundles. A missing scanner,
failed scan or test is a release blocker. Dependabot checks Go dependencies
and pinned GitHub Actions weekly. This does not scan the OS packages or
every optional runtime/container image.

The GitHub workflow runs on PRs, main, tags and a weekly schedule. Tags
produce a candidate with signed build provenance and SHA-256 checksums,
not an automatically published release. Configure the repository before
using it:

- Require pull requests and at least one independent approving reviewer;
  dismiss stale approvals and require the security job, including on admins.
- Protect `v*` tags so only authorized release managers can create them.
- Create the `enterprise-release` environment, restrict it to release tags,
  require an independent reviewer and prevent self-approval/bypass.
- Review the exact commit against the PR checklist, inspect vulnerability
  results and complete live confinement, recovery and interoperability
  acceptance. Record reviewer identity, date, commit, findings and disposition.
- Download the candidate, and verify provenance for each artifact with
  `gh attestation verify FILE --repo OWNER/REPO` (trust the intended repo
  and workflow). Review the candidate checksums before signing in a private
  staging directory.

For a separately trusted release signing key, sign the fixed manifest and
verify the four artifacts using an independently distributed public key
and full fingerprint. Never put a private key in the repo or an archive:

```sh
./deploy/sign-release.sh ./bin FULL_SIGNING_KEY_FINGERPRINT
./deploy/verify-release.sh ./bin /trusted/release-key.asc FULL_EXPECTED_FINGERPRINT
```

The signer refuses a modified pre-existing manifest, symlinks and an existing
signature. Verification pins the fingerprint in a separate temporary keyring,
rejects extra/missing/duplicate paths and verifies actual artifact bytes.
Only publish the candidate after all gates pass; download/installation of
untrusted artifacts before verification is not supported. Local helper
regressions exercise failure paths with mocked GPG; real signing, actual
vulnerability scan, GitHub permissions/attestation and human review must be
completed on the release host/repository.

## 3. Automation scopes, audit and agent stop/revoke

The existing scope names are preserved (no migration or mass key reissue).
REST, MCP and OpenAPI use the same authorization catalog, not just the UI.

| Key scope | Allowed operations |
| --- | --- |
| Personal read | Network status, own device and cluster inventory, DNS policy |
| Personal devices | Read plus enroll/revoke own static devices |
| Personal network operator | Administrator only; devices plus network DNS replacement |
| Service | Read only, selected network inventory |
| Admin/service inventory | Access-policy read; no new arbitrary mutation |

Every authenticated known tool attempt/outcome, including denials and errors,
is recorded in the durable network audit; unknown names are sanitized.
Arguments, response bodies and bearer tokens are not recorded. If audit
persistence fails before execution, the call cannot run. The mutation's
existing transaction/audit remains authoritative if a subsequent outcome
write fails. Discovery and invalid credentials are not tool executions.
There is no new per-tool key schema, OAuth, approval or remote shell.

In the administrator Agents dashboard, stopping a workload is permitted
against the last known generation even if its observation is stale. Start
still requires freshness. Revoking an execution host invalidates its polling
credential and marks its desired workloads stopped. The upgraded poller
receiving a verified HTTPS 401/403 requests stop and boot-disable for all
locally approved managed units. Stops are retried on later rejected polls;
unreachable controllers are not interpreted as authenticated revocation.
The dashboard shows requested, not confirmed, state. Offline hosts cannot
receive a stop; use local systemd/CLI controls for immediate intervention.
Revoke the static VPN device and any separate automation key as well.
Update the installed poller on execution hosts using the setup in
[execution-host.md](execution-host.md) and exercise revocation on a
disposable host before production.

## 4. Control-plane scale

```sh
make scale-check
make scale-check COUNTS=100,1000,5000 CONCURRENCY=32 TRANSPORT=tcp
make scale-check COUNTS=10000 CONCURRENCY=64 TRANSPORT=tcp
# For a restricted environment, TRANSPORT=handler bypasses sockets/TLS.
```

This creates a disposable SQLite controller, enrolls unique synthetic
device identities using the actual persistence path, and uses the production
HTTP handlers. It validates the full gateway configuration using the agent
parser, then executes a concurrent round of config and health calls for all
other devices. It checks that revoked credentials are denied after the load.
Reports include enrolment time, peer payload size, total requests/second,
config/health p50/p95/p99 and failure assertions. Each count uses a clean
database; no existing installation, live VPN or root privileges are touched.
The count limit is 20,000 for this harness.

Optimizations: identity and network authorization reconciliation is skipped
only when both durable audit revisions are unchanged; a changed revision
rechecks access. Gateway client polls avoid building a network-wide peer
index. Expired health events are swept periodically (reads still enforce
the TTL). Agent configuration responses now have a bounded 32 MiB ceiling
instead of 1 MiB; other response limits are unchanged.

One hub-mode, single-controller SQLite benchmark is not a capacity guarantee.
Full mesh generates substantially more peer data; real WAN latency, real
WireGuard interface application, sustained multi-round workloads, PostgreSQL,
multi-controller/HA and large execution-host inventories are separate tests.
Use measured latency and resource usage on the intended deployment to set an SLO.

### Local verification (checkpoint build)

32 concurrent workers, loopback HTTPS and real SQLite storage, one round per
device. Other Go tests ran concurrently; timing is a baseline, not a tuned
capacity estimate.

| Enrolled | Requests | Requests/s | Config p95 | Health p95 |
| ---: | ---: | ---: | ---: | ---: |
| 100 | 198 | 133 | 824 ms | 497 ms |
| 1,000 | 1,998 | 445 | 385 ms | 335 ms |
| 5,000 | 9,998 | 525 | 312 ms | 229 ms |

All requests succeeded and the revoke probe passed for every size. The
5,000-device gateway configuration was 946,223 bytes. Direct-handler runs
(without TLS/sockets) also passed for all sizes, with 18,089 requests/s at
5,000 devices. The HTTPS test reported a few speculative TLS handshakes
closed during teardown; every measured request passed.

Full `go test ./...`, `go vet ./...`, seven execution-host tests and three
release-helper tests passed locally. The latter use a mocked GPG process.
The local Go toolchain was 1.23.12; CI uses a patched pinned version. Full
release gate and race suite are still required. The vulnerability scanner
was absent and unavailable in the offline Go module cache: the release
gate correctly blocked. No release secret/signing key or external reviewer
was available and no release was published.
