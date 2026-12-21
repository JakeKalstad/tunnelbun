# Remote service discovery and background alerts

## Upgrade

Run `make upgrade` on the installed controller and gateway, or upgrade
the gateway using the dashboard's existing agent setup flow.
The new optional systemd unit is installed but not enabled by default.
Existing enrolments, WireGuard routes, keys, and the OIDC issuer are unchanged.

## Background notifications

On the controller:

```sh
sudoedit /etc/tunnelbun/control.env
```

Add the following using your actual operator email address (a VAPID contact,
shared with the browser's push provider):

```ini
TUNNELBUN_PUSH_CONTACT=operator@example.com
TUNNELBUN_RETENTION=standard
```

```sh
sudo systemctl restart tunnelbun.service
```

On your phone, connect the VPN, open the trusted HTTPS Tunnelbun origin,
then open **Messages & calls**, choose your enrolled device, and press
**Enable notifications on this browser**. Grant the browser notification
permission. Android Chrome and other supported browsers use Web Push.
On iOS/iPadOS, add the web app to the Home Screen before enabling
notifications. On mobile operating systems, disabling all browser
background activity can prevent delivery. No native mobile APK is needed.

Close the page and send a device inbox message or targeted room invitation
from another device. An OS alert should appear; opening it takes you
to Messages & calls. The origin must still be reachable to read the
inbox or join the room. The sender does not need access to the recipient's
browser or notification credentials.

Web Push is best effort. It sends a generic encrypted activity payload,
does not include the message, room ID, sender, account or destination
device ID, and expires after five minutes at the provider. Alerts to a
device coalesce within thirty seconds and the bounded dispatch queue
may drop alerts under load; inbox messages themselves remain durable.
The browser vendor's service sees delivery metadata, IP addresses and
the VAPID operator contact. The controller requires outbound HTTPS to
the supported push provider (FCM, Mozilla Web Push or Apple Web Push);
no inbound public controller listener is necessary. Other browser
providers are intentionally refused until explicitly supported.

The optional relational tables hold one encrypted controller VAPID
private key, public key and up to four encrypted subscriptions per
device. Subscriptions are owner-authorized, not hardware-attested.
A browser subscription can move between devices of the same owner
when explicitly enabled. Old subscriptions expire after 180 days
without renewal or after the provider reports that they are gone.
The controller verifies current account and device access before dispatch;
already accepted/in-flight alerts cannot be recalled. Enable again
to renew a registration. Disable before sharing a browser; signing
out does not itself revoke the opt-in registration. You can also revoke
the device or browser notification permission.

In ZDR mode Web Push is disabled, as is stored inbox messaging.
Previous encrypted subscription data is not retroactively erased.
Removing the contact setting or switching to ZDR stops push delivery;
re-enabling standard mode can restore prior registrations. No push
metadata is exported as audit data. Alerts are not an emergency
notification system and do not accept calls in the background.

## Routed DNS-SD

Enable LAN discovery and DNS on the gateway, then refresh:

```sh
sudo systemctl start tunnelbun-dns-refresh.service
sudo tunnelbunctl discover
```

The scanner uses actual LAN mDNS/DNS-SD and SSDP. Supported, recently
observed mDNS records with valid routed addresses now yield ordinary
DNS-SD PTR/SRV/TXT records under `home.arpa`, alongside the existing
A/AAAA aliases. Conflicting hosts are withheld, and the TXT payload is
encoded as hexadecimal DNS wire data to avoid configuration injection.
Instance labels are stable synthetic names. No arbitrary DNS-SD type
or non-routed address is forwarded. From a connected client, using
your actual gateway address:

```sh
dig @10.203.2.1 PTR _services._dns-sd._udp.home.arpa
dig @10.203.2.1 PTR _googlecast._tcp.home.arpa
# Substitute the returned instance:
dig @10.203.2.1 SRV tb-INSTANCE._googlecast._tcp.home.arpa
dig @10.203.2.1 TXT tb-INSTANCE._googlecast._tcp.home.arpa
```

A DNS-SD client that supports explicit wide-area browsing can browse
`home.arpa`. The browser's network discovery page works on Android LTE
without relying on the phone's mDNS API. None of this bypasses gateway
routing or device access permissions.

## Experimental native mDNS on the overlay (IPv4 transport)

On a trusted, discovery-enabled, unrestricted Linux gateway:

```sh
sudo systemctl enable --now tunnelbun-mdns-overlay.service
sudo systemctl status tunnelbun-mdns-overlay.service
```

A foreground alternative (stop the unit first):

```sh
sudo tunnelbunctl mdns-overlay -trust-overlay
```

The responder uses a fresh controller inventory, accepts only enrolled
peer IPv4 sources on the managed WireGuard interface and expires the
inventory when refresh fails. It binds the gateway overlay IP/UDP 5353
and attempts to join the 224.0.0.251 multicast group on the WireGuard
interface. It does not repeat raw packets into the home LAN or listen
on a public interface. It answers direct unicast mDNS queries and
routed multicast QU/legacy one-shot requests with unicast responses.
QM multicast fanout, announcements, probing, IPv6 multicast transport
and general Ethernet bridging are not implemented.

First test explicit unicast from a connected client:

```sh
dig @10.203.2.1 -p 5353 PTR _googlecast._tcp.local +time=2 +tries=1
dig @10.203.2.1 -p 5353 A tv.local +time=2 +tries=1
```

Replace addresses and names with your actual discovered hosts. The latter
answers non-conflicting single-label host names observed in supported
service advertisements. Legacy replies are limited to 512 bytes; a
truncated reply may require explicit service-type queries or the
wide-area DNS-SD resolver on port 53 (the relay does not offer TCP).

Compatible clients that explicitly issue multicast QU or legacy UDP
queries can add **224.0.0.251/32** to the gateway peer's AllowedIPs,
alongside the existing overlay and LAN routes. Ensure the client routes
that group through its tunnel, and enable multicast on a managed
Linux client interface if required. Do not add the group to every peer.
Do not open UDP 5353 on your router or public interface. The gateway's
optional responder sets the multicast flag on its owned interface while
running; other local firewall rules may still need a scoped overlay
allow rule. Disable via:

```sh
sudo systemctl disable --now tunnelbun-mdns-overlay.service
```

Remove the optional group route from clients afterwards. For a normal
remote LAN, the existing `mdns-proxy -lan-interface ... -trust-lan`
can re-advertise service records on a trusted remote Wi-Fi/Ethernet link.

### Android LTE boundary

Android's native resolver explicitly excludes mobile-data and VPN
connections from its system mDNS .local resolution. Adding a group
route cannot force stock Android apps to use it. Chromecast, AirPlay
and other third-party apps may choose a physical Wi-Fi interface and
require additional discovery, media or control protocols. Therefore
neither universal native Cast discovery over LTE nor transparent
multicast for every app is claimed. A custom app can explicitly query
the gateway responder or ordinary DNS-SD. For the existing browser UI,
use the discovery page and home.arpa aliases. If Android cannot resolve
the controller's own .local issuer, choose a planned ordinary-DNS
issuer migration; never bypass TLS certificate errors.

## Validation

Run `go test -race ./...`, `go vet ./...` and
`node tests/rtc_push.cjs`. Tests cover encrypted subscription recovery,
scope and revocation, mock Web Push encryption/delivery, DNS-SD
rendering and QU/legacy packet formatting. Verify live provider
delivery with your phone locked and on LTE, and verify network
socket behavior on a physical WireGuard gateway. These are separate
from automated tests and require your real network and browser.
