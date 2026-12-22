# End-to-end user acceptance

The suite starts disposable configurations and real product processes, then
exercises them through the same browser forms, HTTP API and MCP transports
used by clients. It does not install or upgrade your machine, contact real
cloud providers, reuse your controller state, or modify existing kube contexts
in the default profile.

## Run locally

Place the Tunnelbun and Pipkin source trees beside one another. Install Go
1.23+, Python 3.10+, make, OpenSSL, Node.js, and the usual project build
dependencies (including a C compiler for SQLite). Use a Python virtualenv if
desired, then install Pipkin's Model Lab core requirements into the Python
interpreter running this suite:

```sh
python3 -m pip install -r ../pipkin/requirements-model-lab-core.txt
make test-user PIPKIN_DIR=../pipkin
```

There is no sudo requirement for the standard suite. It builds both products,
uses isolated state and verifies fail-closed behavior. A missing dependency
or failed required case produces a nonzero exit code rather than a green run.

For real Chromium navigation, native form submissions, provisioning assistant
and mobile layouts:

```sh
python3 -m pip install playwright
python3 -m playwright install chromium
make test-user PIPKIN_DIR=../pipkin PROFILE=browser
```

To name a different installed browser:
`E2E_ARGS='--chromium /usr/bin/chromium'`.

### Select one journey

```sh
python3 tests/user_e2e/run.py --list
python3 tests/user_e2e/run.py --pipkin ../pipkin --only controller-api-mcp
python3 tests/user_e2e/run.py --pipkin ../pipkin --only pipkin-workspace
python3 tests/user_e2e/run.py --pipkin ../pipkin --profile browser \
  --only pipkin-browser-workspace
```

Repeat `--only` to select multiple cases. Required build dependencies still
run. Explicit `--tunnelbun-bin` and `--pipkin-bin` options are for testing
a particular binary; the report records SHA-256 and notes that the source
build was not verified. Full source runs should not use them.

### Live tests

Native Pipkin ZDR testing requires Linux Landlock ABI 3+, tmpfs and no swap
(or the appropriate zero-swap cgroup). This starts a real supervised session
and deterministic loopback inference endpoint, imports a folder, reviews,
exports and applies approved changes, removes a project, and checks that the
session and persistent output are gone. It does not loosen the retention
policy when a prerequisite is unavailable.

```sh
python3 tests/user_e2e/run.py --pipkin ../pipkin --profile live \
  --only pipkin-native-zdr
```

Run the standard storage drill on an explicitly chosen test cluster. Supply
the released Pipkin image **by digest**. This creates a fresh random,
restricted namespace, deny-all policy, 1 GiB PVC and unprivileged Pipkin
Deployment; imports a file through a localhost port-forward, replaces the
pod, verifies the original claim and bytes, then deletes only the owned
namespace with a UID precondition. It does not delete an existing profile,
modify host GPU settings, or change the default context. Use a dedicated
test cluster; the test needs namespace/PVC/deployment permissions and a
default StorageClass. Inspect the run log if cleanup fails.

```sh
python3 tests/user_e2e/run.py --profile live --only kubernetes-persistence \
  --allow-live-kube --kube-context tunnelbun-gpu \
  --pipkin-image 'ghcr.io/jakekalstad/pipkin@sha256:REPLACE_WITH_REAL_DIGEST'
```

The digest placeholder must be replaced (64 lowercase hex digits).

## Coverage

| Case | Evidence |
|---|---|
| controller-api-mcp | Real TLS login; two networks; UI enrollment token; device join/config API; read/operator access keys; REST discovery/OpenAPI/metrics; MCP initialize, notification, list and calls; cross-network and cross-origin denial; REST mutation observed over MCP; restart; revocation; audit outcomes and secret non-disclosure |
| controller-identity | Real authenticator setup, recovery codes, MFA login denial, single-use code, personal key invalidation, independent service identity and revocation |
| controller-restart | OIDC discovery/JWKS, database persistence, device configuration, key rotation, database-loss refusal |
| controller-go / controller-python | Existing network access, VPN, provisioning, confinement, cluster, GPU, backup/restore, removal and uninstall regression tests |
| rtc-client | Existing RTC permission, push and device-directory JS contracts |
| pipkin-cli-mcp | Existing executable-level terminal, file/delivery, provider, snippet and MCP workflow |
| pipkin-workspace | Real HTTP directory import, deterministic vLLM-compatible provider, web delivery and stdio MCP inspection of the same job, approval, rejected changes, deletion manifest, download, apply, process restart and removal |
| pipkin-model-quickstart / pipkin-model-lab | Fixture model API, contract/dataset/evaluation registry and existing compute profile/model-lab tests |
| browser profile | Existing real controller/Pipkin navigation, responsive layouts, identity invitation flow, local provisioning assistant fixture, and native Chromium directory upload followed by review lifecycle |
| pipkin-native-zdr | Native runtime enforcement preflight and session lifecycle on the actual kernel |
| kubernetes-persistence | Real PVC and replacement Pod with a published pinned image; synthetic project data only |

The fixture model intentionally returns known edits. These tests do not
measure model quality or prove that a particular third-party model works.
The Kubernetes drill is not the entire live guided GPU deployment: actual
GPU provisioning, model download, inference, CNI enforcement, live WireGuard
routing, mDNS across physical devices, and remote TURN allocations still
require separate test hardware and deployment drills. The existing component
tests cover their contracts, not live hardware. No production changes or
real secrets are needed.

## Reports

Each invocation creates a private, unique directory beneath `test-reports/`
(or use `--out /path/to/reports`). Open `report.html` for the summary and
individual logs; `report.json` and `junit.xml` support CI and trend collection.
`provenance.json` records the tested binaries, digest, timestamp and whether
a binary was prebuilt. Logs contain synthetic test data; keep reports private.

PASS means that case exited successfully. FAIL means a check or process
failed. BLOCKED means a required prerequisite is missing or a required build
did not pass. SKIP is an explicit unselected or non-requested profile case.
Required failures or blockers return 1; a successful selected run returns 0.
The report is updated after each case, so an interrupted or partial run
retains completed evidence. Fixtures use temporary homes and loopback ports.
The suite never calls `make uninstall` on the real host.

For controller-only testing, use `make test-tunnelbun-user` (or
`PROFILE=browser`); there is no requirement for a sibling Pipkin checkout.

At completion, the runner also writes a private `report.zip` containing the
report files, provenance and per-case logs, without fixture directories or
credentials/state files. Review logs before sharing the bundle, particularly
for explicitly enabled live Kubernetes runs. Attach the ZIP when reporting a
failure rather than only the JSON summary.
