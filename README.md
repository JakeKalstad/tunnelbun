<p align="center">
  <img src="branding/tunnelbun-kit/assets/github/readme-banner.png" alt="Tunnelbun — self-hosted private networking, powered by WireGuard" width="100%" />
</p>

# Tunnelbun

**Your devices. Your people. Your world.**

Tunnelbun is a self-hosted WireGuard controller and private networking dashboard built in Go. Connect your computers and phones, invite authorised people, manage optional DNS filtering, and give isolated Linux AI processes their own private-network identity — with guided setup instead of a maze of configuration screens.

## Start with an outcome

A new installation contains no networks. On **Overview**, create a named home/office network, managed cluster mesh, encrypted peer session, or agentic workload, or reuse an existing network. **Prepare your host** walks administrators through gateway enrolment, filtered DNS for clients, and explicit persistent local DNS opt-in for the gateway itself. Existing networks are never removed by upgrading.

Managed agent setup includes a runtime preflight (`tunnelbunctl agent-vpn check-runtime /absolute/path`) and separates interactive home-directory runtimes from managed services. The preflight checks path permissions, not full runtime compatibility. Current cluster provisioning generates a single-host k3d deployment; additional Linux peers can reach its private API subject to network access.

## What you can do

- **Connect devices:** managed Linux agents and standard WireGuard mobile/desktop clients.
- **Reach your network:** configure a gateway and explicitly approved LAN routes.
- **Filter DNS requests:** optional DNS-based browsing protection against listed advertising, tracking and malware domains; not universal ad blocking.
- **Manage access:** built-in OIDC, local accounts and groups, LDAP import and scoped access controls.
- **Talk privately:** browser-based WebRTC rooms for messages, voice and video, subject to connectivity and membership requirements.
- **Bring your AI assistants:** isolated Linux process networking and independently scoped REST/MCP credentials.
- **Connect infrastructure:** single-host k3d Kubernetes API networking and opt-in inventory, not cross-host cluster orchestration.

## Getting started

Start with [QUICKSTART.md](QUICKSTART.md). New Debian/Ubuntu hosts can use the existing `./deploy/quickstart.sh`; RC5 requires a clean SQLite installation; do not run it over pre-release JSON state. See the quickstart for certificate trust, gateway setup, device onboarding and connection verification.

**Clean development checkout:** extract this release into an empty directory; do not overlay a previous checkout. Controller, agent, service names, state paths, network interfaces and identity group names have changed. Stop any earlier installed services using their original checkout before starting the renamed version. Re-enrol devices and use fresh database and certificate state. No compatibility aliases are provided.

## Release status

> **Persistence development:** The controller now uses normalized relational schema 4 exclusively. SQLite is the default; PostgreSQL is selectable. Use fresh disposable state; no migration from legacy storage is provided. See [dual-database integration](docs/dual-database.md) for configuration and verification limits.

V23 RC5 is a staging release candidate, **not approved for production**. Follow the current [production readiness guide](docs/production-readiness.md) and [operational handoff](docs/operations-rc5.md). Remote connectivity still depends on reachable WireGuard endpoints; automatic NAT traversal and a general internet exit node are not implemented. This release has not been independently security-certified and does not guarantee privacy or universal DNS filtering.

## Guided setup and operations

**Start with [QUICKSTART.md](QUICKSTART.md).** The overview now shows a network-specific setup workspace (Network → Access → Gateway → Devices → Verify). Guided gateway setup presents one server-rendered step at a time: Gateway host → Routing & DNS → Apply → Verify → Devices. The selected network and reported readiness remain visible beside the active step. Access is optional for the administrator’s own devices. A successful local report is not proof of a remote handshake.
Self-hosted WireGuard controller with built-in OIDC, local users/groups, LDAP import, dual-stack networks, managed Linux agents, standard WireGuard mobile/desktop onboarding, gateway LAN discovery and DNS filtering. Go controller/agent (controller links mattn/go-sqlite3 through CGO and pgx for PostgreSQL), embedded server-rendered HTML/CSS, pinned Go SQL drivers. JavaScript is limited to the optional WebRTC room page (browser APIs require it). Development release; live interoperability and security review remain required.

## Start here

**New Debian/Ubuntu host:** from the extracted source directory, run `./deploy/quickstart.sh` as your normal sudo-capable user. It installs missing build tools and networking dependencies, builds Tunnelbun, validates mDNS, bootstraps the admin and starts the HTTPS systemd service. Go 1.23+ is the source compatibility minimum, not an approved production toolchain. Use a currently supported, fully patched Go release for production. First-time package downloads and compilation are not instantaneous. Follow [QUICKSTART.md](QUICKSTART.md) for the exact laptop → Android → DNS verification journey.

```sh
./deploy/quickstart.sh
# Already have Go, Make, Python 3, GCC and SQLite headers?
make install
```

Use the printed mDNS URL (default short hostname + `.local`, port 8443). For `tunnelbun.local`, configure Avahi to advertise that hostname first, then `LAN_HOST=tunnelbun.local make install`. No IP-origin fallback. The installer checks that Avahi resolves the name to this host. Trust the verified public CA at `/usr/local/share/tunnelbun/ca.crt`; the private authority stays in `/var/lib/tunnelbun/tls`. See the quickstart for Android/browser trust and scoped UFW rules. The controller runs under the dedicated `tunnelbun` system account. The laptop becomes a gateway through the dashboard, not during bootstrap, so no subnet is exposed without approval.

**Existing relational schema 4 installation:** use `make upgrade`. Legacy JSON and SQLite snapshot installations are not supported; use a fresh host or explicitly reset your disposable installation. It builds both binaries and bundles, updates standard installed paths, refreshes DNS helper files, reloads systemd, restarts services that were running, and preserves existing state, CA, enrolment, config and overrides. Locally modified base unit files are preserved and flagged. Custom paths and legacy agent state require the dashboard upgrade or manual review. Upgrade is not transactional and brief VPN downtime is expected. If the controller runs in the foreground, restart it after the upgrade. Do not uninstall or re-enrol.

**Development checkout:** `LAN_HOST=tunnelbun.local make dev` uses checkout-local `data/` and starts the server in the foreground. Use the actual advertised name. Existing dev state is not automatically migrated to systemd. The installer refuses to create an independent registry over an existing dev checkout. `make reset-password` selects installed or development recovery; stop a development controller first. For an installed controller it runs under the service account with the configured environment, and resumes the previously running service.

## Controller storage

The controller uses `data/state.sqlite3` (development) or `/var/lib/tunnelbun/state.sqlite3` (installed). Set `STATE_FILE` to override the database path. Relational SQLite is the default; set `DATABASE_DRIVER=postgres` and `DATABASE_DSN_FILE` for PostgreSQL. There is no legacy controller fallback. Retain the `.relational-installation` marker with its matching database and CA. The standalone agent remains a static Go binary. Use `make backup` and `make restore-check` for the standard installed controller; see [current persistence operations](docs/dual-database.md). Offline PostgreSQL native backup and staged recovery and opt-in online SQLite backup are implemented; complete the live recovery drills before production.

## Commands

| Command | Purpose |
|---|---|
| `make` / `make help` | Show the available workflows |
| `make install` | Persistent local installation, or upgrade an existing standard controller |
| `make dev` | Foreground mDNS HTTPS development |
| `make upgrade` | Preserve state while updating local installed components |
| `make status` | Show installed and checkout versions and service states |
| `make doctor` | Check agent version and inspect network/services without rebuilding |
| `make cluster-report` | Check local/installed/running agent and authenticated controller build before reporting |
| `make reset-password` | Recover administrator credentials without deleting state |
| `make test` / `make vet` | Race tests and static analysis |
| `make uninstall` | Destructive reset, confirmation required |

Builds produced by Make use a deterministic source fingerprint shared by controller, local agent and architecture bundles. `tunnelbun version` and `tunnelbunctl version` expose it. Raw `go build` binaries are marked `unstamped`; use Make for coordinated upgrades. The cluster-report command rejects mismatches rather than sending an incompatible report; ordinary WireGuard polling remains backwards compatible. `make doctor` reports missing tools (some are optional) and runs agent diagnostics when enrolled. Use `make upgrade` and restart a foreground controller if versions differ. Archive timestamps are normalized so extraction does not create files dated in the future; check your OS clock with `timedatectl status` if GNU Make still warns.

## 2. Set up the laptop as your gateway

1. Sign in as admin. Open **Networks → Home → Guided setup** (or create any network). If the controller is on the laptop, select its recommended physical LAN endpoint, e.g. `192.168.0.24:51820` (replace with your actual address). The dashboard filters common Docker/VM/VPN interfaces from recommendations. UDP port must match the enrolment port. Permit that port on the trusted LAN in your existing firewall; Tunnelbun does not open external router ports or override other firewall policy.
2. Copy the generated gateway installation block to the laptop. It verifies the HTTPS CA, installs the architecture-appropriate binary/units, and prints a browser approval link. Approve the device; refresh the Gateway host step, then continue to Routing & DNS. Already enrolled? Use the upgrade block and select the existing agent, not a new enrolment.
3. Select the gateway and its detected LAN prefix (optional IPv6 LAN prefix only if reported). Enable DNS and optionally service discovery, then save. Overlay IPv6 remains enabled without an advertised IPv6 LAN. The agent validates the prefix/interface and reports degraded state instead of blindly exposing a LAN.
4. Copy the commands from **Apply** to the laptop. This installs nftables/dnsmasq and optionally Avahi, configures scoped forwarding and starts DNS and its refresh timer. Host forwarding is global; other firewall policies still apply. Open **Verify** and refresh until gateway readiness is reported. A local readiness report does not guarantee a remote handshake.
5. Because the laptop is the gateway, it already has a VPN identity. If it uses systemd-resolved and you also want to filter its own browsing, run `sudo tunnelbunctl dns-local`. This is a per-link opt-in, reversible with `sudo tunnelbunctl dns-local -off`; reapply after tunnel recreation. Separate managed Linux clients try to apply the gateway DNS automatically via systemd-resolved after a successful health probe; clients without it need explicit DNS configuration. Avoid running a second agent on the same bun0 interface.

## 3. Connect Android

From the gateway's ready screen choose **Connect Android** or share a setup link through **Invite & onboard**. Install the official WireGuard app. On the phone's browser, download the `.conf` and import it using WireGuard's `+` menu. Alternatively display the **WireGuard configuration QR** on the laptop, then scan it inside WireGuard. An invitation QR opens the browser and is not a tunnel configuration. The downloaded filename is short and WireGuard-compatible. If Android appends `(1)` to duplicate downloads, rename the file to a unique valid name of at most 15 characters before `.conf`. Keep configurations private and delete after importing. Switch on the tunnel and check **My devices** for a recent handshake and gateway byte counts. Static devices have no agent heartbeat. Check the phone's actual endpoint if a handshake fails.

Mobile exports require current gateway readiness. For remote access, public UDP reachability/port forwarding is still required; automatic NAT traversal and opaque relays are not implemented. Ordinary internet traffic remains split-tunnel; only the VPN, advertised LANs and DNS traffic use Tunnelbun. No internet exit node.

## 4. Verify DNS protection

Open **DNS protection** (`/dns`) from the admin sidebar. The gateway fetches [StevenBlack unified hosts](https://github.com/StevenBlack/hosts) over verified HTTPS daily (source: `https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts`). It includes maintained advertising/tracking and malware domains. The bounded download is parsed and validated before atomic replacement; failed fetches retain the previous valid cache and retry hourly. If no cache exists the built-in starter list applies, and the dashboard reports this. No third-party list is bundled in the repository; consult source licensing and upstream attribution for redistributed list data. User block/allow rules remain on each network; conservative exceptions also suppress an overlapping parent block. Cached list is `/etc/tunnelbun/managed-hosts`.

Metrics are **rolling five-minute snapshots**, not lifetime counters or an exact total of every packet. They count observed valid domain queries, matching local NXDOMAIN blocks, forwarded, cached and other/unresolved queries; health probes are excluded. The sample is bounded at 12,000 journal records and indicates truncation. The controller reports last receipt, rule count and source cache age; missing/stale reports are not zero traffic. It receives snapshots approximately every two minutes from the DNS refresh timer. Names are off by default centrally; opt in to latest 50 names with `TUNNELBUN_DNS_REPORT_NAMES=true`. Raw dnsmasq query logs (including local client IPs and names) remain in the gateway journal by default; manage OS retention and access. Disable logging with `TUNNELBUN_DNS_LOG_QUERIES=false`; see `deploy/tunnelbun.dns.env.example`. Only administrators see controller DNS reports, which are held in memory, expire after five minutes and disappear on restart.

```sh
sudo systemctl status tunnelbun-dns tunnelbun-dns-refresh.timer --no-pager
sudo journalctl -u tunnelbun-dns.service -n 40 --no-pager
sudo systemctl start tunnelbun-dns-refresh.service
sudo tunnelbunctl dns-report
# Substitute your actual gateway overlay address shown in DNS protection.
dig @10.203.2.1 example.org
dig @10.203.2.1 tunnelbun-block-test.invalid  # expect NXDOMAIN
```

The dashboard displays actual DNS test commands for each network. Test normal browsing and then verify query counts from the phone. Private DNS/DoH, browser secure DNS, application bypass and first-party ads may escape filtering. DNS blocking cannot reliably remove YouTube video ads. This release is not whole-house DHCP/DNS enforcement or TV internet routing.

## 5. Troubleshooting and development

```sh
make status
sudo tunnelbunctl version
sudo tunnelbunctl doctor
sudo journalctl -u tunnelbunctl -n 50 --no-pager
sudo wg show
sudo tunnelbunctl discover
make test        # race-enabled
make vet
make test-uninstall
```

`doctor` prints public networking diagnostics without private keys or tokens. LAN prefixes must match the same real interface. Correct the numeric UDP endpoint in Guided setup; static clients require a re-export after endpoint/route/DNS changes. The controller HTTPS port is distinct from the WireGuard UDP port. Do not re-enrol to solve a missing handshake or DNS failure. The guided installer uses one managed agent per host and does not overwrite an existing identity. For existing installations use `make upgrade` on the local host; restart any foreground controller and use Guided setup → Gateway host → Upgrade an existing Linux agent on other hosts. New mobile exports are blocked until local readiness is reported. `make uninstall` is a destructive development-only reset; type RESET to confirm. It does not remove shared dependencies or manually configured firewall/router rules.

The embedded documentation at `/docs` includes OIDC, LDAP, Kubernetes, network setup, Android/PC, private TLS, gateways, discovery and troubleshooting. [Previous release notes](docs/previous-releases.md) are historical, not the current quick-start procedure. Live Chromecast discovery remains distinct from native remote casting; the optional Linux mDNS proxy is experimental. No Android-native Tunnelbun APK, whole-house DNS enforcement, high availability, formal OIDC conformance certification or independent audit yet.


## 6. Private messages, voice and video

Open **Messages & calls** (`/rtc`) and select an authorised network. Create a room, share its link, and open it on another device (a separate authenticated browser session is required even if using the same account). The link does not grant network access; the recipient must already be a member. Sign-in returns the recipient to the room. Both parties choose microphone and camera, off by default, then explicitly join. Chat works without either. With media enabled, the browser requests its normal permissions. Messages and media use WebRTC directly; Tunnelbun stores bounded SDP signaling in memory, not chat or recordings. Rooms close on explicit leave, restart, expiry (four hours), or inactivity (15 minutes while waiting, two minutes once both participants join). Navigation no longer closes the room immediately. A 403 identifies missing network membership; a 404 identifies an invalid or unavailable room. Ask for a new room after interrupted negotiation.

**Connectivity:** trusted HTTPS (or localhost development), both devices connected to a reachable network, and usable browser ICE host candidates are required. Optional private STUN/TURN via coturn is available (see below). No SFU, offline messages, push notifications, call history or native mobile app. Browser-selected routing may be LAN rather than WireGuard; a successful VPN handshake does not guarantee that mobile browsers expose usable VPN candidates. The ICE status is informational, not proof of overlay routing. Do not use the room link as a substitute for identity verification; the controller is trusted for signaling. Browser clients stop on signaling failure; this is not enforcement of media disconnection against a modified client.

## 7. k3d clusters on the mesh

Install Docker Engine 28+ (local Linux daemon), k3d v5, kubectl, Python 3 and the matching Tunnelbun agent on the chosen Linux host. Keep the host enrolled and healthy. Do not attach the Docker socket to the controller. Open **Kubernetes** (`/clusters`), select the host, name, number of servers/workers and API port. Check the pod, service and Docker node CIDRs; they must be non-overlapping with each other, Tunnelbun overlays, advertised LANs and actual host/Docker routes. Generate and download the script, then run `bash "$HOME/Downloads/tunnelbun-k3d.sh"` (adjust the path as needed). Run it on the selected host as your trusted Docker-enabled user, not in the web controller. The optional full copy block runs in a separate Bash process, so setup errors do not close your interactive terminal. On failure, review the reported stage and inspect any partially created cluster before retrying. It will request sudo to install the systemd proxy. The overlap check handles Docker networks with null or empty IPAM configuration (such as host and none) without bypassing real CIDR conflicts. If upgrading from V17.1, regenerate the setup script after updating the controller.

The script creates a one-host k3d cluster, publishes the K3s API only to 127.0.0.1, adds the overlay address as a TLS SAN, and starts `tunnelbun-k3d-<name>.service`. The service invokes `tunnelbunctl k3d-proxy`, verifies the selected enrolment and overlay address, binds its TCP listener to the actual owned WireGuard interface using SO_BINDTODEVICE and forwards TLS unmodified to the loopback port. This avoids gateway FORWARD/DNAT rules and does not open arbitrary container networking. Up to 64 concurrent TCP connections per proxy; tunnel removal/recreation triggers rebind via systemd. Host INPUT policy still applies. The local kubeconfig remains private, with permissions 0600, and uses loopback. No cluster-admin secrets are sent to the control plane.

Check `sudo systemctl status tunnelbun-k3d-<name>.service`, `sudo journalctl -u tunnelbun-k3d-<name>.service`, and the script's `kubectl get nodes` output. From a second enrolled peer use a separately provisioned least-privilege kubeconfig with `server: https://<overlay-ip>:<port>` and the actual Kubernetes cluster CA; do not disable TLS verification. Confirm access fails from a non-mesh device. If a host firewall rejects the API, allow only the intended overlay TCP port on the WireGuard interface, not the LAN. The dashboard generates explicit removal commands. `make uninstall` removes standard Tunnelbun proxy units, but deliberately leaves k3d clusters/workloads and local kubeconfigs alone.

This is API networking for single-Docker-host development clusters, with opt-in inventory and optional OIDC flags for new clusters; not cross-host Kubernetes, automatic existing-cluster OIDC migration, automatic RBAC grants, pod routing, IPv6 cluster APIs or workload ingress. Three control-plane containers on one host do not provide host-level HA. See [k3d configuration](https://k3d.io/stable/usage/configfile/) and [Kubernetes authentication](https://kubernetes.io/docs/reference/access-authn-authz/authentication/#openid-connect-tokens).

## 8. Validation

Run `make test`, `make vet`, `make build` and `make test-uninstall`. `tests/browser_smoke.py` exercises ordinary pages without JavaScript; `tests/rtc_smoke.py` exercises two signed-in browser sessions on a disposable instance. Browser and real k3d/WireGuard networking integration must be tested on your Linux machine; Go tests cover authorization, bounded room lifecycle, generated script validation, bidirectional TCP relay and cancellation, not the live kernel socket binding or real browser media.

## 9. Private STUN/TURN and media permission troubleshooting

For a controller co-located with the home gateway, use its actual overlay IPv4 (for example `10.203.2.1`). The relay is optional and is **private IPv4, single host, relay-to-relay only**, not public NAT traversal for WireGuard or arbitrary peer addresses. Both browsers must reach the relay.

```sh
sudo apt install coturn nftables
# Only if the distribution coturn instance is unused:
sudo systemctl disable --now coturn.service
make turn-setup TURN_IP=10.203.2.1
# Restart Tunnelbun using the same STATE_FILE / TURN_CONFIG_FILE.
make turn-check
make turn-status
```

For UFW on a bun0 gateway, permit TCP and UDP 3478 on bun0 only. If existing firewall policy blocks relay-to-relay loopback/local traffic, review that policy rather than opening the relay port range publicly. `turn-check` verifies STUN binding, not authenticated allocation. Open a new RTC room, choose Relay only on both devices, join without camera/microphone first and send a message. The selected ICE pair should indicate TURN. Then use a new room to test audio/video. TURN credentials are HMAC-derived, expire at the room's fixed deadline, and are issued only to authorised joined sessions; they are not individually revocable before expiry. The service applies a dedicated output firewall limiting UDP relay ports 49160–49259 to the selected address and the same relay port range. The shared secret must stay private. No TURN TLS or public NAT mapping is configured; WebRTC media/data remain DTLS encrypted.

If Join displays a media permission error, allow microphone/camera for the exact HTTPS origin in browser and OS settings, and trust the private CA. The page deselects media after a capture failure so you can retry with text only without consuming a room slot. Signaling failures are labeled with their HTTP status; 401 means sign in again, CSRF 403 means reload, and membership 403 means request network access. No need to re-enrol WireGuard.

`make turn-stop` stops the relay; remove the private turn configuration and restart the controller to stop advertising it. `make uninstall` removes the dedicated relay unit and owned firewall table, not shared coturn packages. Live coturn and physical browser tests are required before production use.

## V14: guided operations, cluster inventory and relay readiness

Upgrade the controller **and** the existing agent using Guided setup → Gateway host → Upgrade an existing Linux agent; keep your current state and certificates. Do not run the destructive reset merely to upgrade.

* Local control-plane recovery: an agent with a provisioned private CA and a `.local` HTTPS issuer verifies the same origin over loopback before using that route. TLS hostname and certificate validation are unchanged; the unauthenticated probe carries no device credentials. During transport failures the agent retries this detection. mDNS remains the canonical external name. Remote hosts still depend on their resolver/underlay, and no indefinite policy grace is added.
* On a co-located DNS-enabled gateway, the generated resolver config automatically registers the verified controller hostname with its overlay A/AAAA addresses. Apply with `sudo systemctl start tunnelbun-dns-refresh.service`; verify with `dig @<gateway-ip> tunnelbun.local`. A non-co-located controller needs explicit reachable DNS infrastructure. Some Android apps bypass local DNS or reserve `.local`; test on the actual phone. Do not change the OIDC issuer to a numeric IP.
* RTC relay: open `/relay`. `make turn-setup` selects the standard installed state directory when running a systemd controller, or the checkout data directory for development (custom paths need explicit configuration). It selects the one global IPv4 address on active `bun0` (override `TURN_INTERFACE` or `TURN_IP` deliberately). It refuses an absent/ambiguous interface. Existing coturn deployments are not automatically disabled. Restart the controller to load the private configuration. `make turn-check` verifies STUN only; actual TURN allocations need a relay-only room. If the overlay changes, rerun setup and restart; no automatic relay rebinding yet.
* Kubernetes: `/clusters` lists enrolled hosts. Select Manage host → Prerequisites and run `sudo tunnelbunctl cluster-report` (or `make cluster-report`) on that host. It checks local Docker/k3d/kubectl and queries at most eight k3d clusters, including node Ready and pod Running counts where the API responds, plus aggregate node CPU and memory usage if the Metrics API supplies data. No kubeconfigs or tokens are sent to the controller. The optional systemd timer commands in the workspace refresh the report after each run. Reports are authenticated, volatile and expire after three minutes. Missing data is shown as unverified; a root-run local probe is not a guarantee that the operator's normal Docker account is configured correctly. The controller has no remote execution or Docker socket access. Use only trusted rootful local Docker hosts and locally installed trusted binaries; rootless and remote Docker inventory are not supported. The generated installer validates the current host ID, overlay, dependency versions, port and route overlaps. Suggested CIDRs use known network and fresh reported Docker/host prefixes; the actual installation rechecks the host. Use the upstream verified release packages (no unattended Docker replacement). The generated kubeconfig remains local; cluster removal requires explicit confirmation. Optional new-cluster OIDC configuration generates K3s flags, a read-only CA mount and an explicit host alias for .local issuers; choose a registered public client and verify actual container access. Existing cluster identity changes and RBAC application remain manual. A read-only RBAC manifest preview is available after generating setup. Workload inspection and metrics/log commands are host-side, not remote dashboard actions. Authenticated remote `kubectl port-forward` provides private service access; no automatic pod routing or workload ingress is configured.
* Firewall: guided gateway setup generates scoped UFW recommendations for the advertised WireGuard UDP port, HTTPS and DNS. Review your own policy; rules are never automatically applied. TURN and Kubernetes pages have scoped examples. Existing nftables protections remain in place.

Validation: `go test ./...`, `go test -race ./...`, `go vet ./...`, `make build`, `make test-uninstall`. The root inventory timer is removed by `make uninstall`; Docker clusters are preserved. Live mDNS, TURN, Kubernetes and Android interoperability require a real host.

### Gateway capabilities and local recovery (V17)

Open **Gateway capabilities** from Overview. Select a network and one capability, then use Configure → Apply locally → Verify. A disabled optional capability is not a fault. Fresh authenticated agent reports indicate local gateway/DNS readiness, not end-to-end connectivity. Relay settings are controller-wide; a configured relay is not a verified allocation. Kubernetes inventory is host-specific and expires if not refreshed.

```sh
make doctor                 # compact, no compilation or sudo
make doctor VERBOSE=1       # full service logs and privileged agent checks
make dns-repair             # validate enabled network DNS, restore resolver + timer
make trust-ca               # verify local exported CA and explicitly opt into system trust
make turn-check             # STUN binding only; use relay-only room to verify TURN
```

Use the DNS gateway wizard to disable filtering, then apply its generated script; existing static clients need their configuration refreshed. `make turn-stop` pauses the relay; its controller configuration must also be moved out of the active path and the controller restarted to stop advertising ICE servers. Never expose the private relay publicly. Upgrade restores previously running DNS and relay services after the enrolled tunnel has its expected addresses. An enabled DNS resolver can recover during the refresh timer after valid configuration generation. No web route executes privileged host commands. System trust does not automatically configure browser or mobile trust.

## AI agents & automation

Use **AI agents & automation** in the navigation to deploy an isolated Linux process as a WireGuard device or issue a scoped REST/MCP key. These permissions are independent. See [the agent and automation guide](docs/automation.md) for the three-stage setup, Hermes/vLLM examples, API tool schemas, trust and isolation boundaries.

```sh
make upgrade
# After downloading an agent profile from the dashboard:
sudo tunnelbunctl agent-vpn create ai-agent
sudo tunnelbunctl agent-vpn run ai-agent -- hermes
```

## Production release candidate

V23 (RC5) is a staging release candidate, not a production approval. Review [production readiness and audit findings](docs/production-readiness.md). Run `make release-check` and complete the physical host, network, backup, load and integration gates. Earlier JSON and SQLite snapshot state is deliberately not migrated. Subsequent relational upgrades must retain the matching database and installation marker.

### Production staging (RC5)

See [RC5 operational handoff](docs/operations-rc5.md) for SQLite, recovery and signing-key rotation. Historical [RC4 operational handoff](docs/operations-rc4.md) for the rebrand, startup recovery guard, verification evidence and compatibility notes. See [RC3 operational handoff](docs/operations-rc3.md) for opt-in gateway access policy, credential files, safe retries, audit export and remaining gates. [RC2 operations](docs/operations-rc2.md) describes persistent restricted agents, encrypted controller backups and monitoring. The [automation guide](docs/automation.md) includes `agent-vpn deploy`, `start`, `stop`, `logs`, `managed-status` and `destroy`. Managed mode supports CPU and single-physical-NVIDIA-GPU workloads with strict confinement and root-owned noninteractive runtimes. See [managed GPU workloads](docs/managed-gpu.md) and [confinement](docs/p0-confinement.md) for host capabilities and live verification. This release is not approved for production.

### Managed execution hosts

See [managed execution hosts](docs/execution-host.md) for opt-in dashboard lifecycle management and host setup.

See [persistence architecture](docs/persistence-architecture.md) for the current development direction and historical notes.

### Dual-database development

The standard controller uses typed SQLite/PostgreSQL repositories. See
[dual-database persistence](docs/dual-database.md) for fresh installation,
configuration, native backup and recovery, and outstanding live-driver verification.

### Identity credential security

Fresh installations encrypt recoverable TOTP secrets and active OIDC signing keys in SQL using a separate private installation key. See [identity security and recovery](docs/identity-security.md) for emergency rotation, revocation and backup requirements. Existing unencrypted development state is unsupported.

### Private AI quick start and ZDR

Native Pipkin ZDR is integrated via a zero-swap scope; strict vLLM uses no request or access logs, no prefix caching, and ingress-only firewall rules. Cluster ZDR uses a temporary loopback-only GPU Job. See [the retention and live verification guide](docs/v1-ai-quickstart.md).

Use the **AI quick start** wizard for pinned Hugging Face models, vLLM and Pipkin on a private mesh or an existing GPU Kubernetes cluster. Choose **Data retention** for controller-level ZDR intent and per-workload temporary application state. See [the V1 AI guide](docs/v1-ai-quickstart.md) for prerequisites, security scope and live verification.
