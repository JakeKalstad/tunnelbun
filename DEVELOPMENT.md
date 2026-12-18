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

For a destructive disposable reset only, `make uninstall` requires typing `RESET`. It removes Tunnelbun-owned state, keys, services and networking, but preserves unrelated Docker/Kubernetes resources and shared packages. Manually configured firewall/router rules, custom paths and browser/mobile trust require separate cleanup.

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
