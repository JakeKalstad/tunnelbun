# Enterprise hardening — checkpoint 03: remote access and operations

This checkpoint productizes existing networking and administrator workflows.
No new daemon, database migration, client dependency, SSH relay or browser
terminal is required. It uses the existing WireGuard overlay and gateway
enforcement. It is a source release candidate, not yet a production approval.

## Remote access

Open **Remote access** from the navigation after sign-in.

For a standard mesh, the page lists enrolled overlay targets and conventional
SSH, RDP and VNC endpoints. Administrators see network inventory; ordinary
members see their own non-revoked devices only. Advertised LAN prefixes are
shown if an eligible gateway exists. The endpoints are connection hints, not
service discovery, new access grants or evidence of reachability. Standard
mesh authorization remains unchanged.

For private enterprise access with explicit permissions:

1. Create a fresh dedicated network, assign an upgraded managed gateway with a
   reachable WireGuard endpoint and no advertised LAN routes/discovery, verify
   gateway health, then enable restricted access **before** enrolling other
   devices. Do not try to convert a populated network.
2. Enroll the source and destination separately. Configure the intended SSH,
   RDP, VNC or HTTPS service on the destination; restrict its listener/firewall
   to the intended overlay interface or addresses. Use independent host
   credentials and host identity validation.
3. As administrator select the network, source and destination in Remote
   access. Grant SSH (TCP 22), RDP (3389), VNC (5900) or HTTPS (443). For custom
   TCP/UDP ports use Network access. The remote workspace lists all active
   TCP permissions, and its removal action uses the exact stored directional
   rule. One grant authorizes one source device to a destination port.
4. Wait for a fresh matching gateway policy report. This is reported policy
   state, not a service probe; the page withholds restricted SSH commands
   while the policy is pending. On the selected source machine enable its
   VPN and use the displayed overlay address in the normal client.
5. Remove access when no longer required. A removal can be persisted even if
   the gateway was revoked. The gateway must receive the current policy before
   its runtime enforcement can be confirmed; if unreachable, follow checkpoint
   01 fail-closed lease and independent containment procedures.

The permission change and exact grant/removal audit event are committed
together. The existing 64-rule cap per restricted network applies. The
workspace cannot enable or disable restricted mode. Only administrators can
mutate grants; signed-in ordinary members see only TCP permissions whose
active source device belongs to them, in networks they can currently access.
Source and destination registration, same-network membership, distinct device
IDs and gateway restrictions are checked by the core under the persistence
lock. Gateway-originated grants, external hostnames/addresses and arbitrary
commands are not accepted. Custom TCP ports are supported by the existing
policy model, including when removing a rule through this workspace.

### Connection examples

Use the actual displayed IPv4 overlay address. On the intended source:

```sh
ssh -o StrictHostKeyChecking=yes -p 22 username@OVERLAY_IP
```

Replace the username with the account on the destination. The generated
command omits the username and defaults to the local account; specify
`username@` if needed. Before first use, obtain the server's host key via a
trusted independent channel and install the corresponding known_hosts entry.
On an independently authenticated Linux destination, inspect the public
host-key fingerprint with:

```sh
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Do not disable host-key checking or copy private keys. For RDP or VNC configure
the displayed endpoint in the normal desktop client, enable destination-side
authentication and use verified server identity/encryption where supported.
HTTPS requires a certificate valid for the actual service name used, not a
certificate exception for the overlay IP. The VPN does not authenticate
application accounts or ensure that a granted service cannot relay traffic.

### Access while travelling

Controller HTTPS and the WireGuard UDP endpoint are separate. A remote client
must reach the advertised UDP endpoint (including when off Wi-Fi); managed
agents must independently reach the controller's trusted HTTPS origin.
Use stable ordinary DNS and trusted TLS when remote mDNS is unavailable.
A change of controller origin/issuer is a planned identity and enrollment
migration, not just a URL edit. Reserve a gateway address and configure a
router/firewall UDP forward only if required and authorized. Do not forward
SSH, RDP or VNC to the internet. CGNAT or blocked UDP requires a separately
reachable gateway/routing arrangement; automatic NAT traversal and a new
relay are not introduced by this checkpoint.

The controller connection must not depend solely on the same expiring
WireGuard lease. Plan independent management access to avoid locking yourself
out during maintenance.

### Acceptance matrix

On a disposable real gateway/network:

- From the intended source, connect to the destination and authenticate to
  the remote service. Confirm the service logs show the expected account.
- From a different enrolled device, attempt the same destination port; it
  must fail. Test other ungranted ports from the permitted source too.
- Remove the grant, wait for the new revision, and test both existing and new
  connections over IPv4 and IPv6. Test the kernel lease on controller outage
  as described in [checkpoint 01](enterprise-hardening-01.md).
- Revoke a source and destination separately, confirm neither appears as an
  active permission and test rejected old credentials.
- Test from a different physical network with the intended router/NAT and
  firewall. Confirm ordinary direct/standard network connectivity remains
  unchanged. Use an independent console to recover if tests fail.

No live SSH/RDP/VNC server, WAN deployment or privileged WireGuard traffic
test is performed by the browser/Go regression suite. No time-limited grants,
application-account federation, session recordings, browser desktop, SSH
credential storage or automatic NAT relay are supplied.

## Operations workspace

The administrator-only **Operations** page shows the current registered device
count (not a connected count), reported gateway readiness, links to existing
management pages, and six built-in runbooks:

| Runbook | Expected evidence |
| --- | --- |
| Remote connectivity | Authorized service works; unauthorized source denied |
| Lost or compromised device | Old device, grants and affected application credentials denied |
| Stop/revoke managed agent | Local stopped state and disabled boot activation, revoked credentials denied |
| Backup/restore drill | Encrypted snapshot, isolated recovery, stale credentials invalidated |
| Controller/gateway outage | Current policy renewed; allowed and denied flows verified |
| Release/upgrade | Reviewed build, verified artifacts, post-upgrade health and access checks |

Each includes prerequisites, a procedure, commands where appropriate,
acceptance checks and escalation if verification fails. Commands are displayed
as text; the controller never executes them or collects remote credentials.
Use a trusted local terminal or independently authenticated connection.
Backup status is intentionally marked unmonitored; this workspace does not
claim that a backup succeeded, an alert was delivered or a drill was completed.

Keep the following record in your existing private incident/change system:

- Incident or change ID, operator, timestamp, affected network/device/host IDs.
- Previous/current policy status and relevant audit event IDs.
- Command results (redacted) and explicit acceptance-test outcome.
- Source and destination connectivity results, independent recovery path.
- Last verified restore date, restoration duration, encrypted backup reference
  if relevant. Track any remaining blockers, responsible person and next review.

Never paste bearer tokens, CA private keys, recovery codes, SSH private keys or
raw unreviewed journal output into tickets. The controller audit history records
policy mutations, not application sessions. Preserve logs in a separately
restricted location for investigations.

## Deployment

Use the same reviewed source checkout and `make upgrade` on an installed
controller. Existing managed agents must already support the current
restricted policy and fail-closed lease. No new endpoints need exposing.
The new UI uses existing server-rendered templates with no new JavaScript.
The earlier release-signing, vulnerability scanning, independent review,
live confinement, recovery and deployment gates still apply.

### Local validation

Focused Go regressions passed for remote access, browser session recovery,
restricted gateway automation, the core restricted-access lifecycle, and
the login return allowlist. They cover missing/invalid sessions and CSRF,
ordinary-user mutation denial, same-network enforcement, gateway-source
denial, duplicate grants, standard-network behavior, visible pending vs.
reported state, exact audit targets, custom grant removal across workspaces,
revoked destinations, gateway-loss removal, and runbook authorization.
The complete identity package and focused vet checks for core, control and
identity also passed. The extended suite uses fixture registrations and
HTTP handlers; real gateway/service acceptance, not merely the rendered
connection hints, is required before relying on this feature.
