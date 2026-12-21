# Device messaging and mobile DNS

## Upgrade

Use the normal `make upgrade` on installed controllers and gateways. This
adds a fenced `device_inbox` table and index to the existing version-4
relational storage, without replacing enrolments, keys, or the issuer.
Both SQLite and PostgreSQL use the same repository and controller encryption
key. Back up the installation before upgrading; the existing backup includes
the database and key material when using standard supported configuration.
Avoid downgrading to software that cannot read new application features.

## Browser

Open **Messages & calls** and select your own enrolled device. When you have
only one eligible device, it is selected automatically. Type the recipient's
exact username and optionally the device name. Use **Voice call**, **Video
call**, **Live chat** or **Send message**. For a username alone, one eligible
device on the same network is selected, preferring recent browser check-in
and otherwise using a deterministic device-name order. This does not ring
all devices or broadcast messages. A named device must match exactly and
unambiguously. Both participants must explicitly join before media capture.

Administrators can browse the device directory and launch communications
from People & access or Devices. Ordinary users cannot enumerate other
people's devices or users; they can see their own devices, incoming
communications, and address a known recipient. Direct requests recheck
ownership and common network membership and use the same unavailable error
for unknown or inaccessible recipients. User-scoped REST/MCP device and
cluster lists are limited to their own devices; access-policy inventory is
administrator-only (explicit administrator-issued service identities retain
their scoped inventory authority). Knowing a valid username remains enough
to attempt contact on a shared network; this is not an anonymous contact
or anti-enumeration protocol. Attempts are rate-limited.

Incoming invitations appear on the visible communications page within
approximately five seconds, with a decline action. Refresh to read new
inbox messages. Without JavaScript, check in and refresh manually.
RTC media and live chat still require JavaScript.

Targeted room invitations are ephemeral, constrained to the recipient's
account and the same network, and expire under existing room limits.
An enrolled device's owner can check its inbox from any authenticated browser.
Selecting a physical device uses account authorization, not cryptographic
device binding. Managed agents use their own bearer credentials to poll.
Standard WireGuard-only clients (phones, TVs) use the browser, because the
stock WireGuard application does not implement Tunnelbun messaging.

```sh
sudo tunnelbunctl inbox
sudo tunnelbunctl inbox -ack MESSAGE_ID
```

Messages are not deleted by polling. Acknowledge after processing; retries
are safe. Messages are limited to 2000 UTF-8 bytes and 100 per destination
(10000 total). Inbox bodies use authenticated encryption with the controller's
existing key; sender and destination metadata remain ordinary relational
columns. Expired or revoked-device messages are pruned on access and hourly.
No delivery/read receipts or offline RTC signaling are promised. Optional generic background browser/OS Web Push alerts are available in standard mode; see [mobile discovery and push](mobile-discovery-push.md). Controller-mediated messaging authorizes network membership
rather than enforcing packet-level WireGuard TCP/UDP access grants.
Live RTC remains end-to-end protected by WebRTC transport; stored inbox
messages are not end-to-end encrypted. ZDR disables posting and reading the
stored inbox, retains live ephemeral rooms, and does not retroactively
erase backups or unexpired historical messages.

## LTE test

1. On the phone, turn off Wi-Fi, enable the VPN and look for a fresh
   handshake and traffic counters. Investigate public UDP reachability,
   port forwarding or carrier NAT if there is no handshake.
2. Enable DNS and discovery on the enrolled gateway, confirm the advertised
   LAN prefix, and upgrade its agent. On the gateway:
   
   ```sh
   sudo systemctl start tunnelbun-dns-refresh.service
   sudo tunnelbunctl doctor
   sudo tunnelbunctl discover
   sudo systemctl status tunnelbun-dns.service tunnelbun-dns-refresh.timer
   ```
3. Edit the phone's WireGuard DNS field to the gateway overlay IP. Confirm
   AllowedIPs includes the overlay and LAN prefixes. Existing static profiles
   do not receive changes automatically.
4. From a connected client, use the actual gateway IP and discovered name:
   
   ```sh
   dig @10.203.2.1 tunnelbun-health.invalid A
   dig @10.203.2.1 tunnelbun.local A
   dig @10.203.2.1 tv.local A
   dig @10.203.2.1 tv.home.arpa A
   ```

The first test should return 127.0.0.1 (health marker only). The second
should return the gateway overlay IP if its local HTTPS controller was
verified; use the actual configured issuer hostname. The final two refer
to a hypothetical discovered television. The resolver mirrors supported
DNS-SD host records, checks advertised LAN prefixes, drops conflicting
same-family addresses, and uses short client TTLs. If the controller cannot
refresh inventory, dynamic mappings are removed on the next refresh; if the
timer itself stops, cached configuration can remain stale. Do not use
discovery as authentication of a device.

Native mDNS is link-local multicast, so stock mobile WireGuard does not
extend the Wi-Fi discovery domain across LTE. Some mobile resolvers also
handle .local specially and will not query the gateway's unicast DNS.
Try .home.arpa for discovered LAN services (the application and TLS
certificate still need to support that hostname). Native Cast discovery
and arbitrary .local hosts that advertise no supported service are not
covered. For the controller's HTTPS/OIDC origin, do not replace the name
with an alias or bypass certificate errors. If a phone cannot resolve
the existing .local issuer via unicast DNS, plan a stable ordinary-DNS
issuer migration. Check Android Private DNS, browser Secure DNS, and
tunnel app exclusion settings as diagnostic steps; restore preferred
privacy settings after testing.
