# V9 — Dual-stack networking and LAN discovery

## Upgrade and quick setup

Back up state, identity and TLS files. Upgrade the controller **and every managed agent**; the controller persists a random ULA /64 for each existing network and derives unique IPv6 addresses from existing IPv4 addresses, without changing keys or IPv4 assignments. New WireGuard exports include both families. Existing static exports remain IPv4-only until revoked and reissued; upgrade the gateway and DNS service before distributing the new exports. `make build` publishes both Linux bundles; set `AGENT_DOWNLOAD_DIR` as before.

1. Networks → select network → Guided setup. Assign a gateway with the actual reachable UDP endpoint. IPv6 endpoints use `[address]:port`.
2. Advertise the actual LAN IPv4 CIDR and/or IPv6 ULA/global prefix. Enable **Discover LAN services**. Generate and apply the gateway script using the real LAN interface. It installs Avahi and configures scoped nftables NAT/forwarding for both families. IPv6 LAN NAT66 is deliberately scoped to the advertised prefix; it is not internet exit routing. Existing firewall rules still apply. On multi-homed hosts explicitly review router-advertisement settings on the upstream interface: enabling global IPv6 forwarding may suppress RA unless accept_ra=2 is configured. The generated script enables RA on the chosen LAN interface.
3. Open **Discover LAN devices** on the network or run `sudo tunnelbunctl discover` on a managed peer. The scanner browses mDNS/DNS-SD on the selected LAN, and sends SSDP M-SEARCH on IPv4/IPv6. It reports only allowlisted service types with routable addresses in advertised LAN prefixes. It does not fetch advertised HTTP URLs. Controller inventory is in-memory, expires after three minutes, and is restricted to network members. Missing Avahi or a failed scan is shown on the page. No physical appliance is enrolled automatically.
4. Connect mobile/desktop clients using the new QR or .conf export. Test `ping -6 <peer-ULA>` and IPv4 before testing LAN services. DNS filtering listens on both overlay addresses when enabled; DNS bypass, same-domain ads and ordinary TV internet traffic remain outside its scope.

### Experimental remote multicast service re-advertisement

On an enrolled Linux client at the remote site (not the source gateway), with the tunnel running:

```sh
sudo tunnelbunctl discover
sudo tunnelbunctl mdns-proxy -lan-interface enp3s0 -trust-lan
```

Replace `enp3s0` with the trusted local interface. The proxy binds UDP 5353 to that interface, responds to IPv4/IPv6 mDNS queries using the authenticated discovery inventory, and emits scoped DNS-SD PTR/SRV/TXT/A/AAAA records with synthetic names and short TTLs. It uses a 10-second inventory refresh and stops serving when records expire. This is deliberately opt-in because it makes remote service metadata visible to other local LAN hosts. Those hosts still need a route to the remote address (e.g. their own VPN). Do not run on guest Wi-Fi or a public interface. It does not bridge Ethernet, forward arbitrary multicast, proxy SSDP discovery on the remote LAN, or implement a complete RFC 6762 responder (e.g. probing, known-answer suppression, legacy query handling). Native mobile Cast, AirPlay and media applications may ignore re-advertised services, or use other protocols; interoperability is not established. For local casting keep both devices on their original LAN.

### Local HTTPS

`LAN_HOST=fd12:3456:789a::50` is supported for a stable local ULA (use your actual address); the generated HTTPS origin uses brackets and the certificate contains an IP SAN. Local mode defaults to `[::]:8443`; restrict the listener/firewall to your trusted LAN or set `LISTEN_ADDR` explicitly. Public IPv6 endpoints and public controller TLS remain separate configuration.

# Tunnelbun V8 — Guided gateway and device setup

V3 extends the V2 built-in identity provider. The Go control plane and Linux agent still compile without third-party Go modules. The dashboard is HTML/CSS only. No Keycloak, Pi-hole or custom Android APK is required for this release.

## V8: contextual gateway and device onboarding

Run `make build` on the controller to build both binaries and produce `bin/tunnelbunctl-linux-amd64.tar.gz` and `bin/tunnelbunctl-linux-arm64.tar.gz`. `make bundles` regenerates only the agent bundles. The controller serves these two archives from `AGENT_DOWNLOAD_DIR` (default `./bin` in a development/source checkout). For a packaged systemd controller, publish only these archives in a trusted root-owned read-only directory:

```sh
sudo install -d -m 0755 /usr/local/share/tunnelbun/agents
sudo install -m 0644 bin/tunnelbunctl-linux-*.tar.gz /usr/local/share/tunnelbun/agents/
# Add AGENT_DOWNLOAD_DIR=/usr/local/share/tunnelbun/agents to control.env and restart.
```

Downloads are public executable release artifacts, not network credentials. Publish only binaries built from trusted source. Clients use verified HTTPS, and local private-CA deployments require the public CA in `~/tunnelbun-ca.crt` on the target host; compare its fingerprint independently before trusting it. Do not use insecure curl options or distribute the CA private key. Loopback origins do not generate remote installation commands. A browser which already trusts the controller can download the public CA via the authenticated download link.

**Gateway:** sign in as administrator → Networks → choose a network → Guided setup. Enter the reachable numeric gateway IP:UDP port (controller IP suggestions are only appropriate when it is also the gateway). Copy the installation block to a fresh Debian/Ubuntu amd64 or arm64 machine. It installs the agent and unit files, joins the selected network by browser approval, and starts tunnelbunctl with a closed forwarding guard until the gateway is assigned. Local `.local` origins check system resolution and install the optional Avahi/NSS packages if needed; static Linux agents consult the system resolver for `.local` while still verifying the original TLS hostname. Return to the page and refresh the list, assign the gateway, optionally advertise the actual non-overlapping LAN CIDR and enable DNS. Generate the second block using the actual LAN interface. It checks the selected node ID and bun0, installs nftables (and dnsmasq-base when requested), enables the gateway firewall flag via a systemd drop-in, and enables IPv4 and IPv6 forwarding after the tunnel is up. DNS service and refresh timer are enabled if selected. Commands are selectable or downloadable as shell scripts; review before running. The managed firewall owns a single device-specific nftables table, applies forwarding and scoped NAT for the currently advertised LAN, and denies other forwarding involving bun0. Role/subnet/DNS changes apply on successful config sync. It does not bypass existing firewall chains, publish router ports, or configure client DHCP. Existing gateways must upgrade tunnelbunctl and install the supplied units before applying the generated configuration. The gateway must be trusted: forwarded traffic is decrypted/re-encrypted there.

Use a dedicated host: `net.ipv4.ip_forward=1` is global. Existing firewall rules must permit the WireGuard UDP port and authorised forwarding, and may still drop traffic. Confirm real handshakes with `sudo wg show bun0`; the dashboard's recent contact only reports control requests. If removing a gateway, stop its DNS service/timer, remove the systemd drop-in and forwarding sysctl file if no longer needed, and review forwarding settings and device-specific nftables table (never flush the whole ruleset). Changes to static client routes or DNS address require new config exports. Managed agents without the gateway flag do not configure host forwarding. For a public endpoint behind NAT, forward the specified UDP port to the same port on the gateway. For LAN-only use, choose a reachable LAN IP. The guided installation uses one bun0 agent per host; multi-network agents require separate manual state/interfaces.

**Other devices:** select Connect devices for the network. A device-type selector overrides browser detection, so a PC can provision a TV or phone without pretending to be that device. Classic Chromecast mode hides the WireGuard enrolment form. Managed Linux clients receive complete installation commands using the actual HTTPS issuer, network ID and CA requirements; ordinary PC/mobile users use a standard WireGuard configuration or scan the private QR from another screen. Share an onboarding link/QR through Invite & onboard. The TV guide at `/docs/chromecast` separates Google TV/Android TV with a compatible WireGuard app from original Chromecast/Ultra/Audio and IoT devices that remain on the LAN. Classic Chromecast does not receive a peer identity; VPN clients can access permitted LAN IPs through the gateway. Local Cast works through ordinary local networking; V9 adds remote LAN inventory and experimental mDNS service re-advertisement. Layer 2 bridging, TV internet tunnelling and whole-LAN DNS are not implemented. No promise of blocking video ads.

Upgrade from V7: back up state and identity and TLS files, build and replace both binaries, publish the new bundles, then use Guided setup. No state reset or issuer change required. Generated scripts target Debian/Ubuntu with systemd, not all Linux distributions. No custom native apps, JavaScript, Go module dependencies or additional control-plane services.

## V7: local discovery and private TLS

For a trusted local network, no reverse proxy or public domain is required. Use a single stable HTTPS origin for OIDC, device approval, invitations, and all setup QR codes. Native HTTPS generates a persistent private root CA and a 90-day (or shorter) ECDSA server leaf with the correct hostname or IP SAN; the leaf renews on demand before expiry. The CA is not silently replaced. Use TLS 1.2 or newer. Plain HTTP remains restricted to loopback in development mode.

```sh
sudo apt install avahi-daemon avahi-utils qrencode
sudo systemctl enable --now avahi-daemon
# Use your short system hostname + .local, or configure a matching host-name in Avahi.
unset BASE_URL LISTEN_ADDR
export LOCAL_MODE=true
export LAN_PORT=8443
make build
./bin/tunnelbun
```

Set bootstrap credentials as described below for a new installation. Existing state remains intact. Open the exact origin printed by the controller, e.g. `https://tunnelbun.local:8443`. `LAN_HOST=tunnelbun.local` works when Avahi advertises that name (configure `[server] host-name=tunnelbun` in `/etc/avahi/avahi-daemon.conf`, restart Avahi, and verify name resolution; beware name collisions). With no override the host defaults to the short system hostname. Optional `avahi-publish-service` publishes `_https._tcp` while the controller runs; disable via `MDNS_ADVERTISE=false`. The Avahi daemon handles actual mDNS hostname/address records, not Tunnelbun. Restrict published interfaces using Avahi configuration and restrict access with your firewall. Default local listener is `[::]:8443` (dual-stack on Linux when IPv6 is enabled); `LISTEN_ADDR` can bind only the intended interface IP on `LAN_PORT`. Permit TCP 8443 and mDNS UDP 5353 only on the trusted LAN. If clients cannot resolve .local (guest networks, VLANs, some Android/browser/resolver combinations), use a reserved private IP instead:

```sh
export LAN_HOST=192.168.1.50 # example only; substitute your server's reserved IP
export MDNS_ADVERTISE=false
./bin/tunnelbun
```

Choose one origin before enrolment; IP fallback is an alternative configuration, not a second simultaneous issuer. Local mode rejects conflicting BASE_URL and unexpected HTTP Host headers. Do not change the issuer dynamically: update relying-party configuration and managed node server URLs/trust or re-enrol nodes if migrating an existing instance. Existing invitation tokens remain in state but links generated for the old origin must be replaced. A private IP must remain stable; a hostname is preferred. No NAT traversal or remote mDNS forwarding is provided.

**Trust setup:** export only `data/tls/ca.crt` (default path is next to STATE_FILE; see LOCAL_TLS_DIR). Transfer it by an authenticated out-of-band channel such as a trusted USB/SSH transfer, compare `openssl x509 -in ca.crt -noout -fingerprint -sha256` to the controller's startup fingerprint, and install it as a trusted CA on each browser/device that needs the HTTPS dashboard. Android: Settings → search for Install CA certificate; browser/OS versions vary. Some apps do not trust user-installed CAs. iOS may require explicitly enabling full trust for manually installed roots. Avoid accepting unverified certificates or installing unknown roots. A trusted root can authenticate other sites too, so protect the private key and remove the trust when decommissioning. The official WireGuard tunnel is independent of HTTPS trust. For managed Linux nodes:

```sh
sudo tunnelbunctl join -server https://tunnelbun.local:8443 -ca ./ca.crt -network home
```

`-ca` restricts TLS trust to the supplied CA bundle for the agent and persists the public CA in private node state for later `up` and `dns-config`. Existing agents without a custom CA use system trust. Never distribute `authority.json`, which contains the CA private key. Back it up privately. No certificate-warning bypass, TLS interception, or automatic mobile root installation is provided. For a local gateway, enrol with `-endpoint 192.168.1.50:51820` (use its actual LAN address); this is distinct from the controller HTTPS URL. Remote peers require an externally reachable UDP endpoint or a future relay.

For deployments with a real DNS name, preserve the existing reverse proxy configuration or use `TLS_CERT_FILE` and `TLS_KEY_FILE` with `BASE_URL=https://...` and an appropriate LISTEN_ADDR. Publicly trusted TLS plus split-horizon DNS is preferable for seamless LAN and remote onboarding without installing a CA on phones. A public name's certificate can be obtained with DNS validation even when the service itself is private. The generated CA is not used when cert/key are supplied. Example local systemd environment: `deploy/tunnelbun.local.env.example`. Embedded guide: `/docs/local`.

## V6: invite and onboard

Install `qrencode` on the controller (`sudo apt install qrencode`) to enable shareable QR codes and private WireGuard configuration QR codes. No frontend JavaScript or new Go dependencies. Open **Invite & onboard** from the dashboard or any network detail. There are two distinct workflows:

- **Device setup link**: reusable, non-secret, opens `/connect?network=<id>` and preserves the selected network through login. Only users who already have network access can enrol. Generate a link and QR for your own PC/phone/tablet or share with another authorised user.
- **User invitation**: administrators create a single-use invitation to one network (1 hour, 24 hours by default, or 7 days). An optional username restricts acceptance, but does not verify a new recipient's identity. Copy the link or scan its QR with a phone camera. Send privately. The recipient creates a local account and password or signs into an existing account, explicitly accepts, and continues directly to that network's device setup. The access group is created if missing; administrator access is never granted. Membership can affect OIDC applications which use the same group claim, so review application permissions before sending invitations. No email/SMS verification, open registration, or emailed password is provided.

The device setup page detects mobile/desktop user agents to present appropriate WireGuard installation links. On the same device download and import a `.conf` file; use the private configuration QR only on a different screen from the phone. Managed Linux agents now display a clickable activation link with the short code already filled in, still requiring explicit review and approval. A reachable gateway is required for static WireGuard clients; Linux agents can enrol in direct meshes. OS VPN approval and WireGuard installation/import remain manual.

Invitations persist as hashed secrets in identity.json; raw links are shown once, not recovered from history. The browser is redirected to a clean `/join` URL and uses a short-lived HttpOnly SameSite cookie. GET never consumes an invitation; CSRF-protected POST commits user/group changes and single-use consumption atomically. Existing users keep their previous session authentication age on session rotation. Expired, revoked, consumed, group-deleted, or issuer-disabled invitations cannot be accepted; deleted networks cannot be joined. Revoking an accepted invite is not a substitute for removing the user's group. Disable URL/request logging at your HTTPS ingress (the supplied nginx sample does this); treat user invitation links and WireGuard private configs as credentials. Reopen the original link if the browser handoff cookie expires (30 minutes). Recent invitation history is bounded to 512 records; old non-pending records are pruned. The documentation guide is at `/docs/onboarding`.

Upgrade from V5: back up both JSON snapshots, replace controller and agent binaries, install qrencode, and restart. Existing accounts, keys, networks and devices are retained. Run `make test`, `make vet`, and `make build`. QR image integration tests are skipped if qrencode is unavailable; perform real phone camera and WireGuard import/tunnel tests before deployment. The previous NAT, relay, security review and live networking limitations remain.

## V5: administration and adoption

The controller has a responsive, server-rendered interface with no JavaScript, remote assets, or frontend build step. The overview reports enrolled devices, configured gateways and recent agent contacts (not tunnel status). Networks have dedicated detail pages for configuration, gateway and DNS rules. Devices and activity logs support server-side search and pagination. Identity uses separate Users, Groups, Applications, LDAP and audit views. Ordinary users have a personal **My devices** page, can revoke their own enrolments and cannot view other users' records. The Connect page offers standard WireGuard export and browser-approved Linux agent enrolment; only eligible gateway networks are listed for static configurations. QR export, when qrencode is installed, displays a private scan page. Repeat exports of an active device name in the same owner/network are rejected; revoke or use a different name. New static exports are marked as such and not counted as agent heartbeats; older records lack this metadata and cannot reliably be reclassified.

**Documentation:** `/docs` is publicly readable without sign-in, embedded in the controller, and searchable by guide title and summary. Eleven guides now cover onboarding plus first setup, device connection, networks, Linux, gateways, DNS, identity, Kubernetes, deployment and troubleshooting. Contextual links appear in the relevant admin screens. No private registry data is included in the guides.

**Upgrade:** stop the controller, securely back up state.json and identity.json, then rebuild and replace both binaries. No data reset is required. V5 adds the optional Static field to existing JSON node records; old credentials are retained. Gateway LANs cannot overlap another gateway's advertised LAN. If existing snapshots already contain overlapping LANs, review and correct those manually; this revision validates new settings rather than rewriting existing networks. The original three example networks are still editable/deletable. There are no automatic firewall changes.

**Verification:** run `make test`, `make vet`, and `make build`. The Go tests cover server-rendered routes, authorization, CSRF, personal device isolation, pagination, documentation search, CSS revalidation, duplicate exports and gateway LAN overlap. The optional Python/Playwright smoke test is under `tests/browser_smoke.py`; it is for a disposable local controller and requires Chromium and Playwright only for testing, never at runtime. Start a fresh test instance with BASE_URL and LISTEN_ADDR set to `http://127.0.0.1:18765` and `127.0.0.1:18765` respectively (use separate state/identity paths and bootstrap file). Then run `python tests/browser_smoke.py --password /path/to/test/bootstrap-password --screenshots /tmp/tunnelbun-previews`. The test mutates its disposable registry. Chromium navigation was blocked by the execution environment's browser policy, so actual visual, keyboard and browser interaction verification remains outstanding. QR scanning, mobile apps, LDAP interoperability and real tunnel/firewall/DNS integration also remain unverified. Do not deploy to production without these checks and an independent identity/security review. Go 1.27.4 has not been tested in this environment (Go 1.23.2).

## Dynamic network management (V4)

In the admin dashboard, use **Create a network**. Set a stable lowercase ID (e.g. `office`), an optional display name and description, and optionally a canonical private IPv4 CIDR (`/16`–`/30`). Leave the CIDR blank to allocate the first unused `/24` from `10.203.1.0/24` through `10.203.254.0/24`. The controller rejects overlap with other overlays and configured gateway LANs. It cannot know every client LAN or Kubernetes pod/service range; choose ranges that do not collide with those, too. The Linux agent continues to reject conflicts with local routes.

Use **Manage network** on any card to edit the display name/description, change the CIDR before first enrolment, or delete after revoking every active device. The ID is immutable because it also identifies the access group. Deletion clears pending invitations, device-code requests, gateway and DNS policy; revoked devices remain in the audit/registry history. Deleted IDs cannot be reused. A network can have no devices; all networks can be deleted without the defaults returning on restart. The three original networks are only fresh-install defaults. Existing V3 JSON snapshots and active device credentials are preserved; back up the state and identity files before replacing the binaries. Upgrade `tunnelbunctl` on every managed node/gateway as well as `tunnelbun`; old agents cannot validate custom network IDs/CIDRs. The CLI device-code path requires `-network <id>` explicitly; invite-token mode does not.

Each network has its own gateway and DNS policy. The existing group convention is dynamic: for ordinary users create `tunnelbun-<id>` in **Identity & access**, and assign it to the relevant users. Groups are not created or deleted automatically; this avoids changing existing OIDC application roles. Administrators retain access to all networks. Mobile configuration exports list only authorised networks with a configured gateway. Static mobile configurations must be reissued if gateway routes change. Live CIDR renumbering and simultaneous multi-network membership in a single agent instance are not implemented; migrate with a new network and re-enrol. Use distinct agent state, interfaces and UDP ports for separate instances, if needed. Confirm revoked peers have stopped and old configurations are removed before reusing address ranges.

## Quick start: connect your first phone

1. Build and start the controller using the V2 bootstrap instructions below; publish it over HTTPS. Use one stable issuer URL.
2. On a Linux gateway with a reachable **public IPv4/IPv6 UDP endpoint** (or explicitly configured port forwarding), install `wireguard-tools` and `iproute2`, then run:

   ```sh
   sudo tunnelbunctl join -server https://vpn.example.com -network home -name home-gateway -endpoint 203.0.113.10:51820
   # Replace the documentation IP with your actual reachable endpoint.
   # Open the displayed /activate URL and approve the displayed code.
   sudo tunnelbunctl up
   ```

   Use the supplied systemd unit to keep the agent running. The old invite-token path is still supported with `tunnelbunctl join -token ...`.
3. In the admin dashboard choose the gateway under **Gateways / home**. Leave LAN subnet empty for overlay-only access; otherwise enter a private LAN subnet such as `192.168.50.0/24`. Enabling a gateway changes the network to hub-and-spoke: the gateway decrypts and re-encrypts forwarded packets and must be trusted. It is not an opaque relay. A publicly reachable VPS may serve as a hub instead; it cannot advertise a home LAN unless it actually has a route to it.
4. Enable IPv4 forwarding on the gateway (`sudo sysctl -w net.ipv4.ip_forward=1`; persist only after configuring firewall). Integrate `deploy/gateway.nft.example` into your firewall, adapting the interfaces, assigned overlay IP, network and LAN. The example limits forwarding to the designated overlay/LAN and uses narrowly scoped masquerading for LAN return traffic. If there is no LAN route, omit the LAN forward and NAT rules. Do not flush existing rules or assume this example opens all necessary ports. Check existing input/forward policies, permit the WireGuard UDP port, and permit DNS TCP/UDP 53 only from authorised interfaces. Keep all other inbound access to the gateway restricted as appropriate. If using routed rather than NAT mode, configure the LAN's return routes instead. Do not deploy multiple overlapping networks or advertise the public internet as a subnet.
5. Set up DNS filtering below before ticking the gateway DNS option. In the controller dashboard click **Connect device**, select a network and device name, then download a `.conf` file. On the phone, open the official WireGuard app, import the file and connect. On a second screen, QR export is available if `qrencode` is installed on the controller (`sudo apt install qrencode`). Each download/QR generates a new device; do not click both for the same device. The QR image and config contain the private key; delete after importing. Server-generated private keys exist transiently in memory and the HTTP response, not in the persistent registry. The managed CLI instead generates keys locally. Do not proxy-cache, log request/response bodies, or share exports.

## User and device access

Administrators can access all networks. For ordinary accounts create and assign a group named `tunnelbun-<network-id>` (e.g. `tunnelbun-office`) for each authorised network. Users sign in at `/connect` or `/activate`; ordinary users cannot access the administrative dashboard. Revocation and group removal invalidate devices and outstanding legacy invitations on reconciliation. The running agents refresh every five seconds; static mobile peers depend on the gateway receiving the updated peer list. Existing WireGuard traffic cannot be recalled, and revocation is not instantaneous during a control-plane outage. Revoked devices must re-enrol. Older state using an owner that is not a current Tunnelbun account will be revoked on reconciliation; back up your state first. Avoid making infrastructure gateways owned by a personal account that may be disabled.

The shared Go package `pkg/tunnelbunclient` implements the HTTPS device-code exchange. The `/api/v1/device/start` and `/api/v1/device/poll` endpoints are Tunnelbun-specific, inspired by RFC 8628, not the standard OAuth device grant. The poll secret is high entropy, the visible code is short-lived, approval is bound to the submitted public key and network, browser approval is CSRF protected, and polling is rate limited. Pending challenges are held in memory and disappear on restart. No general OAuth device grant, Android APK, automatic network roaming or relay is shipped yet.

## DNS ad blocking

DNS filtering is optional. On the gateway, install `dnsmasq-base` (the binary, not necessarily the distribution's globally enabled DNS service). The Go agent renders a private resolver configuration from a small bundled domain list, dashboard block/allow rules and optional local hosts/domain files. The resolver binds to the gateway's assigned overlay IP, not `0.0.0.0`; ensure the host firewall rejects overlay-address DNS arriving on other interfaces. The default upstream is Quad9 (`9.9.9.9`), configurable; this is ordinary upstream DNS, not DoH or DoT. Allowlist exceptions win; allowing a subdomain of a blocked parent conservatively unblocks the parent as well. The built-in list is intentionally small and not equivalent to a curated full ad-blocking list.

```sh
sudo apt install dnsmasq-base
sudo install -d -m 0750 /etc/tunnelbun
sudo install -m 0755 deploy/tunnelbun-dns-refresh /usr/local/sbin/
sudo install -m 0644 deploy/tunnelbun-dns*.service deploy/tunnelbun-dns-refresh.timer /etc/systemd/system/
sudo systemctl daemon-reload
# Optional /etc/tunnelbun/dns.env: TUNNELBUN_BLOCKLIST=/etc/tunnelbun/blocklist.txt
# Optional: TUNNELBUN_ALLOWLIST=/etc/tunnelbun/allowlist.txt
# Optional: TUNNELBUN_DNS_UPSTREAM=9.9.9.9
sudo systemctl start tunnelbun-dns-refresh.service
sudo systemctl enable --now tunnelbun-dns.service tunnelbun-dns-refresh.timer
```

Run these commands only after selecting a gateway in Tunnelbun and installing the existing tunnelbunctl systemd unit. If using a local list, supply a reviewed hosts/domain file, one domain per line or `0.0.0.0 domain`. The refresh service validates config before replacing it, restarts the private resolver only when the rendered content changes, and preserves the old configuration if fetching or parsing fails. DNS changes apply on the next successful timer run. The resolver will not start if another DNS service is already bound to the same address/port; resolve that conflict first. `dnsmasq --test` validates syntax, not live connectivity. On gateway removal, stop the DNS service; the timer alone does not stop an already running instance. Do not enable the gateway DNS checkbox until the resolver is reachable. Existing static configurations need reimporting if their DNS or routes change.

The dashboard's **DNS ad blocking** section edits per-network domains and exceptions. Tick gateway DNS to automatically include the gateway address in new mobile exports. Linux clients receive the DNS address in their config API; this version intentionally does not change the host resolver automatically. On systemd-resolved systems, an administrator may configure it with `sudo resolvectl dns bun0 <gateway-overlay-ip>` and `sudo resolvectl domain bun0 '~.'` while connected, and `sudo resolvectl revert bun0` when finished. For whole-house devices without VPN apps, use a trusted LAN router/resolver that can forward DNS to the gateway over its overlay, or run a separate LAN-bound resolver with its own interface-restricted firewall configuration. V3 does not automatically modify DHCP or open a LAN DNS listener.

DNS filtering cannot reliably remove first-party ads such as many YouTube video ads, or DNS requests bypassing the resolver using DoH, Android Private DNS, hard-coded IPs or other resolvers. It is not content inspection or TLS interception. Do not advertise it as comprehensive ad blocking. Chromecast without an app can be reached by subnet route when its LAN is behind a gateway, but V9 discovers LAN services over mDNS/DNS-SD/SSDP and can re-advertise mDNS services on a trusted remote LAN; no guarantee that casting applications work across networks.

## Verification and next work

Builds, Go vet and race-enabled tests run on Go 1.23.2; Go 1.27.4 remains untested here. Tests cover device-code approval and replay, peer isolation, gateway role/routing validation, account revocation, config download and DNS rendering. No privileged WireGuard/network namespace, Android/TV, qrencode, dnsmasq or nftables runtime tests were performed in this environment. The example deployment requires local testing. This is not production-certified OIDC or VPN software. No automatic NAT traversal, encrypted relay, exit node, native Android client, PostgreSQL or fine-grained port ACL is included yet. The gateway is a single point of failure, and hub traffic is visible to the gateway. Static configs do not automatically update; use dynamic managed clients for infrastructure.

---

## Earlier V2 documentation (identity, deployment and API)

# Tunnelbun

A small, self-hosted OIDC-authorised WireGuard mesh. Go control plane and Linux node agent; the dashboard is rendered with `html/template` and embedded CSS, with no JavaScript. This is an initial prototype, not a production-ready Tailscale replacement.

## Current capabilities

- **Built-in OpenID Connect provider** at the control-plane origin. No Keycloak, Authentik, external OAuth client or separate identity service. Local users, stable random subjects, local passwords, groups, account disablement, public/confidential OIDC client registration/revocation, administrator password resets, identity audit records, login and consent screens. `tunnelbun-admins` is the reserved administrator group; the last usable administrator cannot be disabled or removed from it.
- Authorization code flow with mandatory PKCE S256 and state, optional nonce, explicit consent, exact redirect matching, two-minute one-use codes, five-minute RS256 ID tokens and opaque access tokens. Discovery, JWKS and UserInfo endpoints. `groups` is a customary extension scope/claim, not a core OIDC claim. Email is not verified. The RSA signing key and subjects persist; sessions, authorisation requests, codes and opaque tokens are in memory and disappear on restart. No refresh tokens, federation, MFA, device-code grant, dynamic registration, key rotation or conformance certification yet.
- Optional certificate-verified LDAPS connection test and user/direct `memberOf` group import. No password migration or live directory authentication. LDAP is not required for Tunnelbun to run. See below.
- Three fresh-install example IPv4 meshes (fully administrator-managed since V4): `kubernetes` (10.203.1.0/24), `home` (10.203.2.0/24), `p2p` (10.203.3.0/24). All active members of a network can communicate. Group-based network enrolment is implemented; fine-grained port ACLs are not.
- One-time 15-minute enrolment tokens; WireGuard private keys generated locally; hashed enrolment and node API credentials; automatic addresses, peer configuration polling every five seconds, node revocation, last contact, bounded audit logs and atomic JSON snapshots.
- Native Linux WireGuard via `ip` and `wg syncconf`, dedicated tagged interfaces, peer `/32` AllowedIPs, keepalive, conservative route-overlap checks and shutdown cleanup. Configured numeric IP endpoints; no automatic NAT traversal, relay or endpoint migration yet.

## Build and run

Target: Go 1.27.4 linux/amd64 (project owner's supplied version). Minimum Go 1.23. No external Go modules are required for this revision. The build/test environment has Go 1.23.2, not 1.27.4.

```sh
sudo apt update
sudo apt install wireguard-tools iproute2
# Only if you wish to import from LDAP:
sudo apt install ldap-utils ca-certificates
make build
make test
make vet
```

Create a private bootstrap password file on first run. Use a unique strong password of at least 12 bytes. It will not be stored in plaintext by the controller.

```bash
mkdir -p data
chmod 700 data
umask 077
read -rsp 'Initial admin password: ' PW; printf '\n'
printf '%s' "$PW" > data/bootstrap-password
unset PW
export BASE_URL=http://127.0.0.1:8080
export BOOTSTRAP_USER=admin
export BOOTSTRAP_PASSWORD_FILE="$PWD/data/bootstrap-password"
export STATE_FILE="$PWD/data/state.json"
export IDENTITY_FILE="$PWD/data/identity.json"
./bin/tunnelbun
```

Open `http://127.0.0.1:8080`, sign in with your bootstrap administrator, and use **Identity & access** to create users, groups and OIDC applications. Once initial login succeeds, delete `data/bootstrap-password` and unset `BOOTSTRAP_PASSWORD_FILE` (a populated identity store never reboots the administrator). Back up `identity.json` securely; it contains password hashes, client secret hashes, the signing private key and stable subject IDs. Never commit either state file. Existing mesh state remains compatible with this version; old external OIDC users are not automatically migrated and old node ownership/audit strings are retained. Start a single instance only.

For production-like testing, use an HTTPS origin such as `https://vpn.example.com` and the example Nginx reverse-proxy configuration. Do not change the issuer after integrating applications without planning the migration. The control-plane listener remains on loopback. Do not log query strings, passwords, client secrets, session cookies, auth headers or tokens. Apply ingress rate limits and network restrictions; this is an early provider implementation, not an independently reviewed or certified identity system.

### OIDC discovery and endpoints

| Endpoint | Purpose |
|---|---|
| `GET /.well-known/openid-configuration` | Issuer discovery |
| `GET /oidc/jwks` | Public RSA key |
| `GET /oidc/authorize` | Authorization request; redirects to sign-in if necessary |
| `POST /oidc/authorize` | Consent and authorization code |
| `POST /oidc/token` | Code exchange with PKCE (client secret required for confidential clients) |
| `GET /oidc/userinfo` | Claims for the opaque bearer access token |
| `GET /identity` | Administrator-only identity dashboard |

Register a client with an exact HTTPS redirect URI (or a fixed loopback HTTP URI for native tools), choose public or confidential, and copy its generated secret once if confidential. Request `openid profile email groups` as needed. For example:

```text
Issuer:       https://vpn.example.com
Client ID:    kubernetes
Redirect URI: http://127.0.0.1:8000/callback
Client type:  Public
Flow:         authorization_code + PKCE S256
Scopes:       openid profile groups
```

For a Kubernetes API server, configure `--oidc-issuer-url=https://vpn.example.com`, `--oidc-client-id=kubernetes`, `--oidc-username-claim=sub`, `--oidc-groups-claim=groups`, `--oidc-groups-prefix=tunnelbun:`. Create Kubernetes RBAC bindings for the group names you actually assign (e.g. `tunnelbun:kubernetes-admins`). Register a matching redirect for your chosen login helper; the example above is illustrative, and the helper must support required PKCE/state and this provider's limited features. The API server must trust the HTTPS certificate and reach discovery/JWKS. This config does not grant cluster-admin automatically. Actual kubectl login interoperability has not yet been tested. Existing signed ID tokens remain valid until their five-minute expiration even after disabling an account, changing group membership or revoking a client. Those changes invalidate browser sessions and opaque tokens. Since V3, identity-policy reconciliation revokes devices and enrolment tokens when their owner loses access.

### LDAP compatibility

Install `ldap-utils` and `ca-certificates` on the control-plane host (not on VPN nodes). From **Identity & access → LDAP import**:

| Setting | OpenLDAP example | Active Directory example |
|---|---|---|
| LDAPS URL | `ldaps://ldap.example.com:636` | `ldaps://ad.example.com:636` |
| Bind DN | `cn=reader,dc=example,dc=com` | `CN=reader,OU=Service Accounts,DC=example,DC=com` |
| Search base | `ou=people,dc=example,dc=com` | `OU=Users,DC=example,DC=com` |
| Filter | `(objectClass=inetOrgPerson)` | `(&(objectCategory=person)(objectClass=user))` |
| Username attribute | `uid` | `sAMAccountName` |

Use a read-only directory bind account. Install your private directory CA in the host trust store if needed (`/usr/local/share/ca-certificates`, then `sudo update-ca-certificates`). Certificate and hostname verification are mandatory. Enter the bind password each time; it is passed to `ldapsearch` via an unlinked private file descriptor, not argv or persistent Tunnelbun settings. Test connection performs a bounded read-only search, and import commits the results atomically. Set a local password in the user card before an imported account can sign in. Import only reads the selected username attribute, `cn`, `mail` and direct `memberOf` memberships; it never requests password hashes. No auto-provisioning of administrators, no overwrite of existing local accounts, and username/source collisions abort the import. LDAP group identifiers are namespaced `ldap-<hash>` with the directory DN as the description. Reimport refreshes the selected users' LDAP groups while retaining their local memberships and local credentials; it does not delete/disable missing accounts. Group nesting, POSIX `memberUid`, AD ranged membership and live LDAP password authentication are not implemented. Search configuration is entered manually, not persisted; repeat imports are explicit. Maximum 2,000 returned directory entries, 4 MiB output and 20 seconds per search. Test a representative directory before using this in production.

### Systemd controller setup

```sh
sudo install -m 0755 bin/tunnelbun bin/tunnelbunctl /usr/local/bin/
sudo useradd --system --no-create-home --shell /usr/sbin/nologin tunnelbun
sudo install -d -m 0700 -o tunnelbun -g tunnelbun /var/lib/tunnelbun
sudo install -d -m 0700 /etc/tunnelbun
sudo install -m 0600 deploy/tunnelbun.env.example /etc/tunnelbun/control.env
# Edit control.env for your real HTTPS origin and install its TLS reverse proxy.
# Create bootstrap-password in the state directory with mode 0600 and tunnelbun ownership.
sudo install -m 0644 deploy/tunnelbun.service /etc/systemd/system/tunnelbun.service
sudo systemctl daemon-reload
sudo systemctl enable --now tunnelbun
```

After successful bootstrap and administrator login, remove the bootstrap password file and remove its variable from the service configuration. Store identity and network state backups in a protected location.

## Enrol two Linux devices

Replace the example URL and endpoints with real reachable addresses. UDP endpoints are literal IPv4 or bracketed IPv6 addresses, not DNS names. Allow the chosen UDP listen port on each reachable host and forward it at the router if necessary. This is a separate requirement from control-plane HTTPS.

On a publicly reachable server (for example, a Kubernetes node):

```sh
sudo tunnelbunctl join -token -server https://vpn.example.com \
  -name worker-01 -endpoint 203.0.113.10:51820
# paste its one-time token at the prompt (terminal input is not masked)
sudo tunnelbunctl up
```

On another machine, generate another token in the same network:

```sh
sudo tunnelbunctl join -token -server https://vpn.example.com -name worker-02
sudo tunnelbunctl up
```

The endpoint-free device must initiate traffic towards a reachable peer. If both are reachable, advertise an endpoint on each. If neither is reachable, this prototype may not connect them. The example 203.0.113.10 is a documentation address, not an operational endpoint.

On each enrolled host:

```sh
ip address show bun0
sudo wg show bun0
ping 10.203.1.1  # replace with the other device's assigned VPN IP
```

Use the assigned addresses displayed on the dashboard. For a TCP connectivity check run `python3 -m http.server 8081 --bind <vpn-ip>` on one test machine and `curl http://<vpn-ip>:8081/` on another; use a disposable directory. Host firewalls still apply. `tunnelbunctl up` runs in the foreground. Stop it before running `tunnelbunctl down`. Run one agent process per interface/state; do not concurrently manage the same interface with another process. Root or appropriately configured capabilities are required. For multiple independent meshes on one host use different `-state`, `-interface` and `-port` settings; the supplied systemd unit manages one instance.

### Systemd

After successful manual tests, install the units in `deploy/`. The control service assumes an existing `tunnelbun` system user/group, a root-owned mode-0600 `/etc/tunnelbun/control.env`, and the installed binaries. The agent service assumes a root-owned, mode-0600 `/var/lib/tunnelbun-agent/node.json` and prior enrolment. These units are examples and must be reviewed for the target system. The agent stop hook removes only the interface tagged with its device identity.

```sh
sudo install -m 0644 deploy/tunnelbunctl.service /etc/systemd/system/tunnelbunctl.service
sudo systemctl daemon-reload
sudo systemctl enable --now tunnelbunctl
journalctl -u tunnelbunctl -f
```

Revocation removes a peer from subsequent configuration responses and rejects the revoked device's credentials. Connected, healthy agents normally see changes at their next poll. On an outage the default grace is five minutes (configurable via `tunnelbunctl up -outage-grace 15m`); an active process removes the interface after grace plus polling/request delay. If the process is abruptly killed or the host is suspended, user-space lease enforcement alone is not a hard deadline; the systemd stop hook helps with supervised process failures. If a join response is lost or local state cannot be written after a successful server enrolment, revoke the orphaned record and issue a new token. No autonomous token/key rotation or immediate IdP logout propagation is implemented.

## Use cases

### Kubernetes underlay

Enrol hosts before bootstrapping a fresh cluster. Set each kubelet node IP to its mesh address, and choose the mesh address for the control-plane advertise address. Preserve a functioning CNI and choose non-overlapping pod, service, LAN and overlay networks. Check nested-encapsulation MTU, firewall rules, kubeadm certificates and API endpoints, DNS, and node-to-node routing. Existing clusters should be migrated deliberately rather than changing live node IPs blindly. The controller should be reachable independently of the cluster. The built-in provider can issue Kubernetes identity tokens independently of the underlay; configure API authentication and RBAC explicitly as described above. This prototype is an underlay, not a CNI or Kubernetes NetworkPolicy implementation.

### Home network

Enrol Linux devices in `home`; a reachable home server or another peer with forwarded UDP allows direct connections to that device. It does not yet route traffic on behalf of non-enrolled LAN devices, provide a full-internet exit node, or support mobile clients. Add subnet advertisements, approved routes, explicit forward firewall rules and return routing/SNAT before exposing a LAN. No shared bridge or Ethernet broadcast domain is created.

### P2P chat/video

Enrol both Linux machines in `p2p`. If connectivity is established, applications can exchange TCP/UDP over the stable virtual IPs. This is a layer-3 network. The VPN itself does not provide chat, media transport, WebRTC signaling or browser UI. A native Go app could use Pion WebRTC; browser WebRTC generally requires JavaScript for the RTC application, independently of the JavaScript-free administration dashboard. NAT traversal and a relay are needed for dependable connectivity across arbitrary networks.

## Architecture / next milestones

1. PostgreSQL migrations and transactional IPAM, persistent sessions, group-based network policy enforcement, device roles, node key rotation, audit exports, and integration tests. Replace the JSON store before multi-replica deployment. Implement explicit deny-by-default ACLs with host enforcement before admitting mutually untrusted users.
2. Browser-to-device enrolment flow with device-bound proof and automatic renewal, service identities for Kubernetes, authenticated watch/long-poll, DNS and endpoint updates. Add reliable controller outage/revocation policies and separate node identities from bearer credentials.
3. NAT traversal: candidate gathering, STUN on the actual transport socket, endpoint exchange, authenticated connectivity probes, UDP hole punching, roaming, and path monitoring. Native kernel WireGuard does not expose a general-purpose socket multiplexer; consider a userspace WireGuard transport or a local transport shim. A separate public STUN socket alone cannot establish arbitrary mappings for the kernel WireGuard socket.
4. Add relay fallback forwarding opaque WireGuard packets, authenticated relay peers, bounded queues, rate limits and resource quotas. Do not use a conventional hub as a purported end-to-end relay: terminating the tunnels on a hub exposes cleartext there.
5. Add subnet routers, mobile/desktop clients, metrics, DNS, and Kubernetes integration/packaging.

## Source layout

```
cmd/tunnelbun/     Controller binary
cmd/tunnelbunctl/      Node CLI and foreground agent
internal/core/   Network registry, enrolment, IP allocation, audit, persistence
internal/control/ HTTP API and embedded dashboard
internal/identity/ Built-in OIDC issuer, users/groups, clients, sessions, LDAP import
internal/agent/  Linux WireGuard reconciliation and API client
deploy/          Systemd and reverse proxy examples
Makefile         Build, test, vet, dependency targets
```

The small prototype deliberately uses no PostgreSQL, Redis, frontend JS, custom tunnel encryption, CNI, dynamic NAT traversal or relay. Treat the controller as a trusted network authority: it selects authorised peer public keys and network addresses. Encrypted payloads bypass it during direct connectivity. Private keys and persistent tokens stored on agents require OS-level protection. This code has not undergone a security review or production-load test.

## Verification scope

The automated suite covers the full local browser login/consent/code exchange, discovery, JWKS, JWT signature and claims, invalid redirect and PKCE, code replay, client revocation, stable subjects and signing key, admin lockout prevention, LDAP LDIF parsing and import collisions, and existing node enrolment/reconciliation. It is not an OpenID Foundation conformance suite. A live LDAP server and actual WireGuard tunnels were not available in the build environment; test those integrations before deployment. No third-party identity service is used.

## V10: readiness, guided repair and hardening

Upgrade the controller first, publish newly built bundles, then open **Networks → your network → Guided setup**. The page diagnoses missing gateway assignments, missing endpoints, stale or absent agent health, unapplied policy, forwarding/firewall and DNS. A gateway may be locally ready even if a remote client cannot reach its UDP endpoint; a recent handshake is evidence for a peer, not a universal reachability test. Old agents continue to work but report unknown readiness until upgraded. Static WireGuard exports are still permitted when a valid gateway is assigned, with a warning if health is unknown or not ready.

The installation script embeds the public CA from the authenticated dashboard and performs HTTPS preflight before downloading the bundle. Verify the CA fingerprint through a trusted channel; never copy installation commands from an untrusted page. Browser trust for private CA HTTPS is still a separate one-time setup. A standalone setup link is not a WireGuard configuration QR. No TLS verification bypass is used.

For an existing V9 agent, use **Upgrade existing agent** from Guided setup. It stops the standard service, moves the standard agent state to `/var/lib/tunnelbun-agent/node.json` with a root-only `node.json.v9-backup`, updates the generated gateway service override, installs the new bundle and restarts the service. It does not change controller state, identity or CA. This separates agent secrets from the controller's systemd state directory, including when both run on one host. Stop manually running agents first. Custom state paths and custom systemd overrides require manual migration. Retain the backup only as long as necessary; it contains the private WireGuard key and device credential. If using a manual installation, update the deployed unit and DNS refresh script along with the binaries. New enrolment refuses to overwrite a legacy state file. Controller and agent state writers use Linux advisory process locks; run only one controller against a state/identity pair and one managed agent per state file. Network filesystems and multi-instance operation remain unsupported.

Agent health is authenticated with the existing device token, bounded, held in memory, server-timestamped and expires after 45 seconds. The administrator sees detected local prefixes and endpoint suggestions; explicitly choose the LAN to advertise. The auto-interface resolver refuses ambiguity and matches the actual advertised prefixes. The DNS probe checks a reserved local record, not upstream availability or ad-block efficacy. Gateway policy updates which fail validation or cannot be applied remove the tunnel rather than retaining stale peer permissions; transient transport outages retain the configured bounded outage grace. Gateways must run the managed firewall. Existing third-party firewall rules, external router port forwarding, Android CA trust and physical network testing remain administrator responsibilities. Endpoint changes require re-exporting old static configurations.

The device activation endpoint limits outstanding challenges per direct connection source (16, in addition to the global cap); a reverse proxy shares that quota unless deployed with a separate trusted rate-limiting layer. This is not a substitute for ingress-level abuse controls. No externally sourced dependencies or JavaScript were added.

### Gateway validation hotfix (V10.1)

Gateway validation now identifies the rejected field or the overlapping network and retains the submitted LAN prefixes and options. For a basic overlay-only gateway, leave both LAN prefixes blank and disable LAN discovery; enable discovery later after adding a valid non-overlapping LAN prefix. State-storage failures are reported separately and logged by the controller. Existing agent binaries and state formats are unchanged.

## Clean development reset (unreleased versions)

**Destructive:** from a trusted checkout on the Debian/Ubuntu systemd host:

```sh
make uninstall             # type RESET when prompted
# make uninstall CONFIRM=1 # unattended destructive test-host reset
make build
```

The reset stops/disables Tunnelbun controller, agent, private DNS and refresh timer,
terminates manually started Tunnelbun executables on this host, removes standard
systemd units/drop-ins, owned/tagged WireGuard interfaces and Tunnelbun-specific
nftables tables. It removes `/etc/tunnelbun`, `/var/lib/tunnelbun` (including legacy
agent state), `/var/lib/tunnelbun-agent`, installed executables and published bundles,
Tunnelbun forwarding/RA sysctl files, and this checkout's `data/`, `bin/` and `.env`.
It also removes a standard non-login service account and an unused service group,
plus individually installed local CA certificates matching the generated CA when
available. Source, Git history, and shared system packages are retained. Stop any
external supervisor first; custom state/installation paths need manual cleanup.

**Global networking:** earlier versions did not record original runtime forwarding
and router-advertisement settings. The reset removes the project-owned persistent
sysctl files but deliberately does not force global forwarding off or reload every
sysctl. Docker/Kubernetes/other services may depend on them. A reboot applies the
remaining system configuration. Manually added UFW rules, router port forwards,
Avahi hostname overrides, or separately installed reverse proxy configurations
must be reviewed manually; no unrelated firewall or network configuration is flushed.

On phones, delete old WireGuard profiles and remove the old private CA from the
OS/browser trust store. Browser cookies can also be cleared. A new controller
creates new identity/signing keys and a new CA; old clients and OIDC tokens are not
valid for the new installation. Custom external TLS certificates are not removed.

For a fresh local run after rebuilding, use the Local HTTPS and bootstrap instructions
above. Do not reuse an old `.conf` or CA. Reserve your real LAN IP and configure the
actual Wi-Fi/Ethernet interface, rather than a container bridge.
