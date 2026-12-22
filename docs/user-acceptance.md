# End-to-end user acceptance

[Handbook](README.md) · [API/MCP](controller-automation.md) · [Release gates](production-readiness.md)

> **Before you start:** use a disposable staging checkout and build prerequisites. Done when all required selected cases pass; verify any live gates separately.

Test the actual user journeys using isolated controller state, real HTTP and
MCP traffic, built binaries and synthetic data. The default profile does not
install or upgrade the machine, change existing kube contexts or use real
cloud providers. No sudo is needed. Fixture tests do not establish live
GPU, networking or model quality.

## Run Tunnelbun by itself

Install Go 1.23+, Python 3.10+, make, OpenSSL, Node.js and build dependencies
including a C compiler for SQLite. From the source checkout:

```sh
make test-tunnelbun-user
```

This is the normal controller-only regression gate; no Pipkin checkout
required. For real Chromium navigation and native forms, install Playwright
and Chromium in the test Python environment:

```sh
python3 -m pip install playwright
python3 -m playwright install chromium
make test-tunnelbun-user PROFILE=browser
```

For an existing compatible browser use
`E2E_ARGS='--chromium /usr/bin/chromium'`. Use a virtual environment where
the system Python requires it.

Select individual journeys, including dependencies:

```sh
python3 tests/user_e2e/run.py --product tunnelbun --list
python3 tests/user_e2e/run.py --product tunnelbun --only controller-api-mcp
```

Repeat `--only` for multiple cases. Required build failures block dependent
tests. Explicit `--tunnelbun-bin` and `--pipkin-bin` test particular
binaries; provenance notes that source builds were not verified.

## Integrated Pipkin workflows

Place both source trees beside one another and install the Pipkin Model Lab
core requirements into the interpreter running the suite.

```sh
python3 -m pip install -r ../pipkin/requirements-model-lab-core.txt
make test-user PIPKIN_DIR=../pipkin
make test-user PIPKIN_DIR=../pipkin PROFILE=browser
```

| Journey | Evidence |
|---|---|
| controller-api-mcp | TLS, login, enrollment, scope discovery, REST/MCP mutation continuity, restart, revoke and audit |
| controller-identity | MFA, recovery, personal-key invalidation, service key lifecycle |
| controller-restart | Schema persistence, OIDC/JWKS, device config, signing key rotation, missing database refusal |
| controller-go / controller-python | Provisioning, recovery, confinement, backup, uninstall, access and cluster fixture contracts |
| rtc-client | Browser client permission/notification contracts |
| browser profile | Real Chromium navigation, forms, responsive views and assistant fixture |
| pipkin-cli-mcp / pipkin-workspace | Executable-level workflow, upload, review, changes, rejection, delete, export, restart |
| pipkin-model-quickstart / pipkin-model-lab | Fixture model, datasets and evaluation contracts |

The supplied deterministic model endpoint returns known changes, not a
judgment of a model's quality. Passing fixture tests does not prove
production behavior for a real GPU, WireGuard, TURN, CNI or external MCP
client.

## Explicit live tests

Native ZDR requires actual Landlock, tmpfs and no swap or zero-swap cgroup.
It runs a supervised disposable session and checks imported/modified/exported
synthetic data and cleanup.

```sh
python3 tests/user_e2e/run.py --pipkin ../pipkin --profile live \
  --only pipkin-native-zdr
```

On a **dedicated** test Kubernetes context with namespace/PVC/deployment
permissions, default StorageClass and a verified released image digest:

```sh
python3 tests/user_e2e/run.py --profile live --only kubernetes-persistence \
  --allow-live-kube --kube-context tunnelbun-gpu \
  --pipkin-image 'ghcr.io/jakekalstad/pipkin@sha256:REPLACE_WITH_REAL_DIGEST'
```

Replace the digest with its actual 64 lower-case hex digits. This creates a
fresh restricted namespace, 1 GiB PVC and non-root deployment, imports
synthetic files, replaces the pod, verifies persistence and deletes only
the UID-bound owned namespace. It does not change default contexts or
delete existing profiles. Review the log if cleanup fails. Separate live
guided GPU provisioning, CNI/ZDR, real-device networking and RTC are still
required.

## Read the report

Every run creates a private unique directory under `test-reports/` (or
`--out`). Open `report.html`, use `report.json` or `junit.xml` in CI,
and inspect the per-case logs. `provenance.json` records binaries and
digests. At completion `report.zip` gathers those files, excluding
fixture directories and state files. Review logs before sharing.

PASS means selected case passed; FAIL means an actual check/process failed;
BLOCKED means a required prerequisite failed/missing; SKIP means explicitly
nonselected or an optional profile. Required failure or blocker returns 1,
successful selected run returns 0. The report updates as cases complete.
The suite does not run uninstall on the real host.

Use the [release gates](production-readiness.md) before production promotion.

## Where next?

[Review release readiness](production-readiness.md).
