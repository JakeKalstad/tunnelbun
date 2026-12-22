# Networks, devices and remote access

[Handbook](README.md) · [Identity](identity-security.md) · [Operations](operations.md)

> **Before you start:** an administrator, a reachable Linux gateway and at least one client. Done when the allowed service works from the enrolled client and unauthorized access fails.

Tunnelbun connects enrolled devices over WireGuard. A gateway can route
authorized traffic to your LAN and provide DNS filtering and local discovery.
It is split-tunnel networking, not a generic internet exit VPN.

## Create a network and gateway

1. From **Home**, select **Set up home access**, or use **Networks → Networks** to create a named network.
2. Select the intended Linux gateway attached to the LAN, or enroll that host using the generated command. Run commands on that host, approve enrollment and reuse existing registrations where possible.
3. Open the network's routing/DNS settings. Choose the actual LAN subnet and a reachable WireGuard UDP endpoint, not a Docker or loopback address.
4. Apply the generated settings on the gateway. Review firewall changes and wait for verified readiness.
5. For restricted service-level access, use a new dedicated network and enable restrictions **before** enrolling other devices; do not convert a populated LAN network blindly.

![Networks inventory](assets/screenshots/networks.png)

![Network settings and gateway](assets/screenshots/network-settings.png)

## Connect a phone or computer

Use **Connect a device** and select the network and platform. Use the Linux
agent instructions or the platform's WireGuard client. An invitation QR opens
onboarding; a WireGuard profile QR imports a private device configuration.
Each device requires its own identity; never share its profile or private key.

Under **Networks → All devices**, inspect enrollment, last handshake and
traffic. Use **My devices** for your own devices. Verify a permitted service
from the newly connected client, not just the enrollment page.

![Device inventory](assets/screenshots/devices.png)

When away from home, your WireGuard endpoint must be reachable from the
remote client; a private LAN IP usually is not. Router UDP forwarding or
another deliberately reachable endpoint may be required. Tunnelbun does not
automatically traverse NAT. HTTPS onboarding has its own reachability needs.

## Browsing protection

In the selected gateway network, enable DNS filtering and apply the generated
DNS configuration. Connect the client, then open **Networks → Browsing
protection** to review actual queries, blocks and freshness.

![DNS and ad blocking](assets/screenshots/dns.png)

For the Linux gateway's own browser on systemd-resolved:

```sh
sudo tunnelbunctl dns-local
# Optional: persist the local preference
sudo tunnelbunctl dns-local -persist
# Undo the local preference
sudo tunnelbunctl dns-local -off
```

If DNS refresh fails, use `make dns-repair` on the gateway and examine
`sudo journalctl -u tunnelbun-dns-refresh -n 30 --no-pager`.
Raw query logs may remain in the gateway journal; configure
`TUNNELBUN_DNS_LOG_QUERIES=false` where required. DNS blocklists cannot reliably
block first-party/video ads, direct IP requests or clients using their own
encrypted DNS.

For LAN discovery, enable **LAN discovery** and DNS on the gateway. Unicast DNS
can mirror recent LAN service hosts into `.home.arpa` and `.local` records, with
DNS-SD support for compatible clients. Stock mobile Chromecast menus and
native multicast discovery over LTE are not guaranteed. Do not substitute a
different alias for the HTTPS/OIDC issuer.

## Remote services and directional access

Open **Remote access** to find conventional SSH, RDP, VNC and HTTPS connection
hints. For an ordinary network these are hints, not new grants.

![Remote access](assets/screenshots/remote-access.png)

For a restricted network:

1. Enroll the source and destination separately and install/configure the service on its destination.
2. In **Remote access**, select the network, source, destination and required service. For custom TCP/UDP ports, use **Networks → Network access**.
3. Grant only the necessary port, then wait for a fresh matching gateway policy report.
4. Connect from the permitted device with its normal client. Verify server identity and the service's own authentication; a VPN identity is not an SSH or RDP login.
5. Test denial from an unapproved device, then remove the exact grant when no longer required.

![Restricted access policy](assets/screenshots/access-policy.png)

Only administrators mutate grants. Gateway policy reporting is not a service
reachability probe. Managed Linux peers renew a kernel-enforced lease only
after successful policy application (default 30-second outage grace).
Static WireGuard profiles depend on a managed gateway for this expiry/revocation
behavior. The mesh-interface lease is not a host-wide kill switch.

## Remove access

Revoke the device in the dashboard and remove its local WireGuard profile
or stop its managed agent. Confirm that the peer is no longer reachable;
offline peers and direct static peer configurations need independent
containment. Before removing a network, revoke its active devices and remove
dependent grants. Confirm the exact network ID in the UI.

For upgrades and owned-resource reset, see [Operations](operations.md).

## Where next?

[Connect a device](connect-device.md) or [find a networking fix](troubleshooting.md#dns-handshake-or-remote-access-isnt-working).
