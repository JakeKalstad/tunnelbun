# Tunnelbun quickstart

**One command to install the controller. Guided setup to connect your laptop and phone.** Tunnelbun is an unreleased, self-hosted VPN and identity platform. Start on a trusted Debian/Ubuntu Linux host with systemd, sudo access, internet for package installation, and a Wi-Fi/Ethernet LAN shared with your Android phone. The source archive must already be extracted. No Keycloak, Docker, Node.js or external Go modules are needed for the core VPN.

**Fresh installation:** relational SQLite (schema 4) is the default. Earlier JSON and SQLite snapshot databases are deliberately unsupported; use a clean data directory. The `tunnelbun` / `tunnelbunctl` commands and service names are retained. Existing unencrypted relational development databases also require a fresh state directory. Keep the matching database, `.relational-installation` marker, `.identity-key` file and certificate authority for subsequent relational upgrades. PostgreSQL configuration and current limitations are documented in [dual-database persistence](docs/dual-database.md).

## 1. Install

Open a terminal in the extracted source directory and run as your normal user (new installations only):

```bash
./deploy/quickstart.sh
```

This installs missing build tools (Go 1.23+ required), networking packages and QR support, builds the controller and both Linux agent bundles, validates mDNS, prompts for an administrator password, creates a dedicated system account and starts the native HTTPS systemd controller. If your distribution's Go package is too old, install a supported Go toolchain from https://go.dev/dl/ and retry. First-time package downloads and builds take longer than subsequent cached builds. No fixed completion time is guaranteed.

If Go, Make, Python 3, GCC and SQLite development headers are already installed, use `make install` instead. By default the URL is `https://<short-hostname>.local:8443`; use the exact URL printed. To keep the name `tunnelbun.local`, configure the existing Avahi `[server]` section with `host-name=tunnelbun`, restart Avahi, and verify `avahi-resolve -4 -n tunnelbun.local` returns this host's actual LAN address. Then run `LAN_HOST=tunnelbun.local make install` (or `LAN_HOST=tunnelbun.local ./deploy/quickstart.sh`). The installer does not rewrite shared Avahi or firewall configuration. A hostname conflict or blocked mDNS must be corrected before setup proceeds. Use a stable hostname: the HTTPS origin is also the OIDC issuer.

### Trust the HTTPS certificate

The installer prints the fingerprint and public CA path:

```text
/usr/local/share/tunnelbun/ca.crt
```

Verify the fingerprint with `openssl x509 -in /usr/local/share/tunnelbun/ca.crt -noout -fingerprint -sha256`. On Ubuntu, if you trust this authority, install it in the OS trust store:

```bash
sudo install -m 0644 /usr/local/share/tunnelbun/ca.crt /usr/local/share/ca-certificates/tunnelbun.crt
sudo update-ca-certificates
```

Some browsers use separate trust stores; import the same verified public CA there if needed. Transfer only this public certificate to Android securely and install it through Settings → search “Install CA certificate”. Never transfer `authority.json`, `state.sqlite3`, or device state. Never bypass certificate verification. Applications may reject user-installed CAs; use a publicly trusted HTTPS deployment when that is necessary.

If UFW is active, open HTTPS only on the intended LAN. For example, if the gateway's actual Wi-Fi interface is `wlp4s0` and the LAN really is `192.168.0.0/24`:

```bash
sudo ufw allow in on wlp4s0 from 192.168.0.0/24 to any port 8443 proto tcp
```

Use your actual interface, prefix and configured port; check `ip -br addr`, `ip -4 route` and `sudo ufw status`. Avahi needs local multicast UDP 5353 on the selected trusted LAN. Do not expose the dashboard to the entire internet just to resolve a LAN firewall issue.

## 2. Connect your laptop and Android phone

1. Open the printed mDNS HTTPS URL and sign in as `admin` with your new password.
2. Open **Overview → Home or office network → Set up a private network**. Name your network (no example networks are supplied), then choose **Set up gateway**. In **Gateway host**, choose the laptop's physical LAN endpoint (not Docker or loopback), paste the generated gateway installation block, and approve the browser enrolment. If already enrolled, choose the existing agent rather than making another identity.
3. In **Routing & DNS**, assign it as gateway, select the detected actual LAN prefix (IPv6 LAN optional), enable DNS filtering and discovery as desired, and save, then run the generated commands in **Apply**. Open **Verify** and refresh. Apply the scoped firewall commands if needed. Refresh until local readiness is reported. The laptop is now an enrolled VPN device. A recent handshake is a separate verification.
4. On Android install the official WireGuard app. Open **Connect a device** on the dashboard. Select Android from the platform selector and choose your network. Download the configuration on the phone and import it, or display the private WireGuard QR on the laptop and scan it inside WireGuard. An invitation QR only opens the web onboarding page. Enable the tunnel. Use a distinct configuration for each device.
5. Open **Devices** for the phone's handshake and traffic counters. Open **DNS protection** for query totals, actual observed blocks and list freshness. Test browsing and the dashboard's generated DNS commands. On the gateway laptop itself, `sudo tunnelbunctl dns-local` enables local systemd-resolved filtering; `sudo tunnelbunctl dns-local -off` reverts it. DNS blocking is not guaranteed for YouTube or encrypted DNS bypasses.

## 3. Day-to-day commands

```bash
make status             # service states and versions
make doctor             # local build vs installed/running agent, host tools and networking
make upgrade            # update installed standard binaries/units/bundles; preserve state
make reset-password     # recover admin without destroying identities or CA
```

For an existing checkout-local development controller, use `make upgrade` to update its installed agent and then restart `make dev` in the controller terminal. Do not run `make install` over checkout-local state; it intentionally refuses to create a second identity. Use `LAN_HOST=tunnelbun.local make dev` only if Avahi is already advertising that name. Development CA: `data/tls/ca.crt`. Development password recovery requires stopping the foreground controller first. Installed password recovery stops and restarts the running standard service.

## 4. Optional services

- **Messages & calls:** open `/rtc`, create a room on an authorised network and share the link. Both participants must sign in and join. Trusted HTTPS and browser media permissions are required. Optional private relay: install coturn, ensure its distribution service is not already running (stop it only if unused), run `make turn-setup` and restart the controller. `make turn-check` checks STUN; use a relay-only room to verify actual TURN. The relay must have a live overlay address; do not expose it publicly.
- **Kubernetes:** install Docker Engine 28+, k3d v5 and compatible kubectl on the enrolled Linux host using their upstream instructions. Run `make cluster-report`, then visit `/clusters` for prerequisites, inventory and a generated creation script. Download it and run `bash "$HOME/Downloads/tunnelbun-k3d.sh"` (adjust the path as needed). The controller never gets the Docker socket. Cluster reports refuse a stale installed agent or mismatched controller build.

## 5. Recovery and removal

If a command fails, run `make doctor`, `sudo journalctl -u tunnelbunctl -n 30 --no-pager` and `sudo journalctl -u tunnelbun -n 30 --no-pager` (the latter applies to systemd installation). Do not re-enrol merely because DNS or a handshake fails. If the agent is outdated, use `make upgrade`, restart the development controller if applicable and retry. If `.local` stops resolving, check Avahi, the physical LAN and firewall. The co-located agent uses verified loopback HTTPS when available; the external browser still needs mDNS or overlay DNS.

For a **destructive development reset only**, use `make uninstall` and type `RESET`. It removes Tunnelbun-owned state, keys, services and networking; it preserves unrelated Docker/Kubernetes resources and shared packages. Remove old phone VPN profiles and CA trust. Custom paths, manually added firewall rules, browser trust and router configuration require separate cleanup. Never run this on an installation whose credentials you wish to retain.

See [README.md](README.md) for architecture, detailed operating instructions and limitations. The in-app handbook is at `/docs`. Live device interoperability and independent security review remain release gates.

### After connecting your gateway

From **Overview → Prepare your host**, choose gateway, DNS protection or protection for browsing on the gateway itself. The last option uses `sudo tunnelbunctl dns-local -persist` after DNS is verified; undo it with `sudo tunnelbunctl dns-local -off`. The preference is local to the enrolled gateway. This is system DNS configuration, not a guarantee against bypass by application-specific encrypted DNS.

For ongoing management, open **Gateway capabilities** and choose Private networking, DNS protection, RTC relay or Kubernetes. Follow the compact Configure → Apply locally → Verify stages for each capability you need. Optional services may be left unconfigured. For local diagnostics run `make doctor`; add `VERBOSE=1` for full service details. For DNS protection, enable it in Routing & DNS, then run the DNS-only setup block shown in Verify on the selected gateway (no source checkout required). Check both overlay DNS addresses with the generated dig commands, then refresh readiness. If the resolver is already configured and the tools are installed, `make dns-repair` from a checkout on the gateway is an alternative. Upgrade the gateway agent if direct health queries pass but the dashboard still reports DNS not ready. For a standard installed controller, `make trust-ca` offers explicit system-wide CA trust after displaying its fingerprint. Browser and phone trust may still require manual installation.

### Optional: private AI agent

In the dashboard, open **AI agents & automation → Set up isolated agent** and follow Network → Run agent → Verify. Select a ready gateway network and download the agent profile. On Linux with the current `tunnelbunctl` installed:

```sh
sudo tunnelbunctl agent-vpn create ai-agent
sudo tunnelbunctl agent-vpn run ai-agent -- hermes
```

For a local model server or MCP access, see [AI agents & automation](docs/automation.md). An isolated agent has only its assigned VPN routes, not ordinary internet access. The runtime is not a filesystem sandbox.

## Before production

Use a supported, patched Go toolchain. Run `make release-check` and follow [the production readiness checklist](docs/production-readiness.md). V18 automation keys must be reissued on upgrade to V19.

For persistent restricted AI services and offline backup, see [RC2 operations](docs/operations-rc2.md). Managed workloads support installed root-owned CPU and NVIDIA runtimes; see [managed GPU workloads](docs/managed-gpu.md) and [confinement](docs/p0-confinement.md) for kernel requirements. Interactive mode isolates networking only. Complete staging validation before production.

For a fresh dedicated agent network, first use **Network access** to enable restrictions on a verified gateway before enrolling other devices, then grant only the services needed. [RC3 operations](docs/operations-rc3.md) explains the new flow, optional credential files and staging checks. Existing Home networks are unchanged. Do not downgrade a controller with restricted policies.

For SQLite recovery and signing-key rotation, see [RC5 operations](docs/operations-rc5.md).

## Private AI and retention

For strict workloads install the separate native Pipkin ZDR release first. The wizard checks the zero-swap scope, native retention status and selected model. See [the live ZDR drills](docs/v1-ai-quickstart.md).

Open **AI quick start** to deploy a pinned Hugging Face model with vLLM and configure Pipkin on an authorised mesh client, or install the stack into a prepared GPU-enabled Kubernetes cluster. The wizard generates reviewed local deployment commands; nothing runs on the controller automatically. Use **Data retention** to select controller ZDR and opt individual managed workloads into ephemeral application state. See [private AI quick start and retention](docs/v1-ai-quickstart.md) for prerequisites, verification and limits.
