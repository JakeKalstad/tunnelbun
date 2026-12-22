# Developing Tunnelbun

This guide takes a fresh source checkout to a running local controller. For installing and using Tunnelbun, see [README.md](README.md).

## 1. Clone and install dependencies

Clone the Tunnelbun repository using its published clone URL, then enter the checkout:

```sh
git clone "REPOSITORY_URL" tunnelbun
cd tunnelbun
```

Replace `REPOSITORY_URL` with the actual repository URL before running the command. An extracted clean source release also works.

Use Debian/Ubuntu Linux with systemd and sudo access. Install the development and core networking dependencies:

```sh
sudo apt update
sudo apt install git make python3 gcc libsqlite3-dev pkg-config \
  wireguard-tools iproute2 avahi-daemon avahi-utils openssl ca-certificates \
  nftables dnsmasq-base dnsutils qrencode
```

Install a supported, patched Go toolchain from [go.dev/dl](https://go.dev/dl/) if the distribution package is unsuitable. Source compatibility starts at Go 1.23; that minimum is not a production security recommendation.

```sh
go version
go mod download
make help
make build
```

The package list is a suggested Debian/Ubuntu baseline; consult the actual installer and Make targets for distribution-specific or optional dependencies. Docker, k3d, coturn and GPU runtimes are only needed for their respective features.

## 2. Run the controller locally

```sh
sudo systemctl start avahi-daemon
avahi-resolve -4 -n "$(hostname -s).local"
make dev
```

Use the advertised mDNS hostname and the HTTPS URL printed by the controller. If necessary, explicitly select the existing advertised name:

```sh
LAN_HOST="$(hostname -s).local" make dev
```

Do not change shared Avahi configuration merely to match an example hostname. To use `tunnelbun.local`, configure Avahi to advertise it first and verify it resolves to the host's actual LAN address. The hostname is also the OIDC issuer.

Development runs in the foreground using checkout-local `data/`. Follow the controller's administrator setup output. Verify and trust the development public CA at `data/tls/ca.crt` if required:

```sh
openssl x509 -in data/tls/ca.crt -noout -fingerprint -sha256
```

Import the verified CA into your browser or system trust store; never disable certificate validation. See the user README for the trust workflow.

Use **Overview** to create a network and enrol a Linux gateway or device when testing actual networking. The foreground controller does not automatically make its host a gateway. Follow the generated enrolment and Apply commands.

## 3. Edit, rebuild and test

Stop the foreground controller before restarting it after source changes. Use Make rather than raw `go build` for coordinated binaries and agent bundles: Make stamps a shared deterministic source fingerprint, while raw builds are marked `unstamped`.

```sh
make build
make test
make vet
make test-uninstall
```

`make test` runs race-enabled tests. Browser smoke tests are in `tests/browser_smoke.py` and `tests/rtc_smoke.py`; inspect their prerequisites and invocation before running them against a disposable instance. The supplied documentation does not specify their dependency installation commands.

If testing with an installed agent, update it after changes and restart the foreground controller:

```sh
make upgrade
make status
make doctor
```

For agents on other hosts, use **Guided setup → Gateway host → Upgrade an existing Linux agent**. Do not create another identity just to update a binary. Cluster reporting requires matching controller and agent builds.

## 4. Architecture and storage

- Go controller and standalone static Go agent; embedded server-rendered HTML/CSS. JavaScript is limited to the optional WebRTC page.
- SQLite via CGO and PostgreSQL via pgx; normalized relational schema 4.
- WireGuard for device networking, built-in OIDC and local users/groups with LDAP import.
- Privileged gateway and workload commands execute on the selected host, not through the controller web routes.

| Setting | Purpose |
|---|---|
| `data/state.sqlite3` | Default development database |
| `/var/lib/tunnelbun/state.sqlite3` | Default installed database |
| `STATE_FILE` | Override database path |
| `DATABASE_DRIVER=postgres` | Select PostgreSQL |
| `DATABASE_DSN_FILE` | PostgreSQL DSN file |
| `LAN_HOST` | Advertised HTTPS hostname |

For PostgreSQL setup and recovery, follow [dual-database persistence](docs/dual-database.md). Preserve the database, `.relational-installation` marker, `.identity-key` and CA together. Fresh installations encrypt recoverable TOTP secrets and active OIDC signing keys using the separate installation key. Legacy JSON, SQLite snapshots and unencrypted relational development databases are unsupported.

Do not run `make install` over checkout-local state. The installer refuses to create a second identity. Use a separate clean environment for testing the installed service.

## 5. Test the installed service

On a clean disposable host, run `./deploy/quickstart.sh` or, with dependencies already installed, `make install`. The controller runs under the dedicated `tunnelbun` account. Its public CA is `/usr/local/share/tunnelbun/ca.crt`.

```sh
make status
make doctor VERBOSE=1
sudo journalctl -u tunnelbun -n 50 --no-pager
sudo journalctl -u tunnelbunctl -n 50 --no-pager
sudo wg show
```

Use `make upgrade` for supported installed state; it preserves credentials and configuration but is not transactional and can briefly interrupt service. Stop a foreground development controller before using `make reset-password` for development recovery.

For a destructive disposable reset only, `make uninstall` requires typing `RESET`. It removes Tunnelbun-owned state, keys, services and networking, but preserves unrelated Docker/Kubernetes resources and shared packages. It also removes the invoking user’s standard connector configuration and dedicated Minikube GPU profiles with a private Tunnelbun creation receipt matching the original Docker container, including workloads and volumes. Recovered or legacy profiles without proof of ownership are preserved. External cluster namespaces, custom paths, shared NVIDIA packages, and browser/mobile trust require separate cleanup.

## 6. Integration testing

| Feature | Live verification |
|---|---|
| WireGuard | Enrol two devices, verify handshakes and permitted routes; test denied access. |
| DNS | Use generated dig commands, verify actual blocks and client reports. |
| RTC | Two authenticated browser sessions; text first, then audio/video and relay-only TURN. |
| Kubernetes | Install Docker Engine 28+, k3d v5 and compatible kubectl; report host, create cluster, verify private API access and denied non-mesh access. |
| AI | Verify isolated routes, scoped MCP access and managed workload confinement on the intended host. |
| ZDR | Run the native Pipkin zero-swap and vLLM retention drills, including cluster Job cleanup. |
| Persistence | Test both database drivers, backup and staged recovery, including identity keys and CA. |

Go tests do not establish live kernel socket binding, physical browser media, Android interoperability or GPU confinement. `make turn-check` verifies STUN, not TURN allocation. Local gateway readiness does not establish a remote handshake.

## 7. Reference documentation

- [Production readiness](docs/production-readiness.md) and [RC5 operations](docs/operations-rc5.md)
- [Persistence architecture](docs/persistence-architecture.md), [dual-database persistence](docs/dual-database.md) and [identity security](docs/identity-security.md)
- [Agent automation](docs/automation.md), [execution hosts](docs/execution-host.md), [confinement](docs/p0-confinement.md) and [GPU workloads](docs/managed-gpu.md)
- [Private AI and ZDR](docs/v1-ai-quickstart.md)
- [RC2 operations](docs/operations-rc2.md), [RC3 operations](docs/operations-rc3.md), [RC4 operations](docs/operations-rc4.md) and [previous releases](docs/previous-releases.md)

Run `make release-check` before staging a release. V23 RC5 is not approved for production; complete the documented live security, networking, recovery, load and integration gates.


### DNS syntax and recovery regression

On Ubuntu/Debian with `dnsmasq-base` installed, run `make test-dns`.
The suite uses the installed resolver's `--test` mode against synthetic
dual-stack, printer and Chromecast configurations (no live DNS listener),
and exercises recovery against mocked systemd services. The Go syntax test
skips when dnsmasq is absent; the dedicated Make target requires it.

A long DNS-SD TXT record must fit within the conservative configuration
line limit; short records retain raw hexadecimal encoding, while long
printable records use quoted TXT syntax. An unrepresentable advertisement is
omitted without affecting its hostname. Failed syntax checks retry without
marked PTR/SRV/TXT advertisements only; application host records, block
rules, upstream, overlay bindings and logging restrictions remain unchanged.
If the reduced configuration is also invalid, it is not installed.

### Persistent local cluster connectors

The connection-specific `connect` workflow offers a systemd **user** service after successful scoped inventory verification. No root service, remote shell or controller-held admin kubeconfig is introduced. The unit is named `tunnelbun-connector-<connector-id>.service`, references the exact private configuration and the current checkout, and restarts after failures. Keep the checkout at its original location. A logged-in user manager is required; boot without login requires separately approved systemd lingering (not enabled automatically).

Managed connectors check the Kubernetes token expiry every five minutes and renew within one hour of expiry using the previously selected local admin context. The existing API endpoint and CA must still match. Manual renewal requires stopping the connector to avoid concurrent writes. Controller tokens are not automatically rotated. Uninstall disables marked user services before removing local connector state. External namespaces remain untouched.

### Guided local provisioning and controller status

Run `make provision-local` as your normal management user on the intended Kubernetes or GPU host. In Applications or Private AI, register a connection and open its guided local setup link. Open its single-use authorisation URL within ten minutes, then use the dashboard link in the same browser. The assistant binds to loopback, validates Host, Origin, a session cookie and a per-process CSRF token, and exposes only fixed operations. The session expires after four hours and can be locked immediately. It offers a dropdown of discovered Kubernetes contexts for existing clusters; for a GPU development workspace the create step checks already prepared graphics support, and connect includes GPU verification. Run `make provision-local-gpu` for explicit initial NVIDIA host preparation before the HTTP listener starts. Advanced standalone checks remain available.

The guided connector chooses a suggested unused namespace and cluster label. It verifies the controller CA and credential and obtains explicit local approval before creating resources, including optional read-only GPU reporting. The browser path starts the persistent local user service automatically after scoped inventory verification. The advanced command still permits custom namespace names and foreground operation.

The controller accepts authenticated setup reports at `POST /api/v1/cluster-connectors/{id}/setup`. HTTPS and the exact registered connector bearer token are required. Reports contain only an allowlisted phase and state. They never bind a namespace or dispatch an application job. The current stage is held in memory for up to 15 minutes of visibility and replaced by a healthy live inventory report. Raw output, model input, credentials, paths and discovered context lists are not sent in these reports. This permits retrying failed first-time setup without binding to a namespace that never became operational.

The local helper's private checkpoint retains only action, status and stage outcomes. Registration coordinates and selected context stay in memory; another registration cannot inherit a previous completed connection state. Interrupted operations are not automatically replayed. The browser worker runs as the local user, uses a fixed operation allowlist with typed JSON on stdin, never accepts commands or invokes sudo, and emits only fixed result codes. Session credentials and registration inputs are not persisted by the assistant. The connector itself keeps its scoped credentials in the existing private configuration. Host changes still require terminal approval and existing sudo checks before browser authorisation. There is no dashboard-controlled remote shell or cluster-admin credential upload. See [local authorisation boundaries](docs/local-browser-authorisation.md).

Install the updated controller and scripts together. If an older connector already bound a failed setup to a namespace, inspect it locally; revoke that unused registration and register again if needed. Failed namespace creation can leave partial resources, which are not adopted or automatically deleted. Recovered GPU kubeconfigs do not confer ownership: reset removes a profile only if its new private ownership receipt matches the original Docker container. Unverified older profiles require explicit local cleanup.

### Browser authentication recovery

Interactive controller pages distinguish an absent, expired or invalidated session (303 to sign-in) from an authenticated role/policy error (403) and an invalid form/CSRF token (403 with a recovery link). Browser login carries only an allowlisted relative GET destination and non-secret navigation hints. The identity provider validates this again on POST; unrecognised paths, external URLs, drafts and credentials are never forwarded. Expired mutations are not replayed: the user signs in and opens a fresh form. Existing OIDC consent is bound to the old session and requires a fresh client authorisation; MFA enrollment retains its restricted security-only flow.

Use the shared browser-auth helpers for new HTML routes; keep API/bearer endpoints, RTC signals, background heartbeats and machine exports on status-based authentication. A browser navigation to the protected CA or audit export may reopen the relevant workspace after login; machine clients retain the original status-only contract. The independent loopback provisioning assistant continues to use its own locally authorised session, not the controller login.

### Reset a broken local GPU cluster

`make reset-kubernetes` deletes verified local GPU profiles without uninstalling the controller. To explicitly delete a recovered or partially created Minikube profile, use `make reset-kubernetes PROFILE=tunnelbun-gpu`. Both require RESET confirmation (or CONFIRM=1 for unattended use). Workloads and model volumes in deleted clusters are lost. Close any active local provisioning assistant first. Kubernetes API access is not required; cleanup uses a disposable kubeconfig and the local Docker daemon. Connector registrations remain in a Kubernetes-only reset; remove stale registrations in the controller before reconnecting. Other Minikube profiles and k3d clusters are not selected by the explicit reset. Full `make uninstall` also removes verified GPU profiles and controller state. If deletion fails, receipts are retained for retry.

### Full local reset

`make uninstall` destroys verified owned GPU clusters and their storage. It also
stops legacy AI loopback port-forwards matching the dedicated GPU kubeconfig,
context, namespace and workload. Unverified GPU profiles block completion; use
`make reset-kubernetes PROFILE=<profile>` only after verifying that the selected
profile is yours to destroy, then retry uninstall. Shared clusters and packages
are not automatically deleted. Active setup assistants must be closed first.

### Orphaned GPU connection files (UX-25)

Uninstall and GPU creation now distinguish a missing cluster from a missing ownership receipt. Both require successful local Docker inventory, Minikube inventory (including invalid profiles), and absence of saved profile/machine directories before removing private orphaned `.config` and `.owned` files. An inaccessible daemon is not proof of absence. The setup assistant offers creation rather than repair for a confirmed absent GPU workspace. Live clusters still require an ownership receipt or explicit profile reset. Legacy k3d and external clusters are not automatically destroyed; their ownership is not established by a name alone.
