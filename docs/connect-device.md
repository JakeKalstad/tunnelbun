# Connect a device

[Handbook](README.md) · [Networking](networking.md) · [Get unstuck](troubleshooting.md)

> **You'll need:** access to a Tunnelbun network, the reachable controller address, and a compatible device. You are finished when the device has a recent WireGuard handshake and you can reach an allowed service. A Chromecast without a VPN app stays on the LAN instead.

## Choose your device

Open **Connect a device**. Pick the network and your platform. If no network is available, ask its administrator to share access; if you're the administrator, [set up a gateway](networking.md#create-a-network-and-gateway) first.

| Device | What to choose |
|---|---|
| Android or iPhone/iPad | WireGuard app and either a file or private profile QR |
| Windows, macOS, Linux computer | WireGuard app and downloaded profile; optional managed Linux agent |
| Google TV or Android TV | WireGuard if the TV supports it; otherwise use the LAN gateway |
| Classic Chromecast, printer or appliance | No VPN client; use the LAN gateway |

## Share access or join a network

On the controller, open **Share access**, choose the network, then create an invitation for the intended person. Share the link or invitation QR privately. They open it, sign in or create their account if allowed, and choose their device. An invitation QR opens a website; it is not a WireGuard tunnel profile.

If a connection link does not open, verify the controller hostname and its public CA on the receiving device. The canonical HTTPS origin must resolve and be reachable. mDNS names may not resolve on LTE or another LAN.

## Android, iPhone and iPad

1. Install the official WireGuard app from your device's app store.
2. On Tunnelbun, choose the platform and network. Generate one profile for this device.
3. From WireGuard, import the downloaded file, or scan the private WireGuard profile QR displayed on a second screen.
4. Enable the tunnel. Check **My devices** and test the intended private service.

Keep the QR or file private: it contains the device's secret. Generate a different profile for a second device. Never scan a login or invitation QR into WireGuard.

## Desktop and managed Linux

Install the WireGuard client on Windows, macOS or Linux and import the downloaded profile. Alternatively, choose the guided Linux agent flow for automatic configuration/policy updates, health reporting and the managed lease.

Run the displayed local commands on the intended Linux host and approve only the activation code you recognize. Codes expire; request a new code if the original is no longer available. If already enrolled, upgrade the existing agent rather than creating a duplicate.

After connecting, check a recent handshake and traffic in **My devices**. On a managed Linux device you can also run:

```sh
sudo tunnelbunctl doctor
sudo wg show
```

## Google TV

For Google TV/Android TV with a compatible WireGuard app, create a separate TV profile and transfer the private file through a trusted local method. Import it in WireGuard and enable the tunnel. Not all TV models support profile import. If the app or import method isn't available, use the LAN gateway approach below.

## Classic

A classic Chromecast, printer or similar appliance cannot install WireGuard. Leave it on its normal LAN. The administrator [configures a gateway](networking.md#create-a-network-and-gateway) on that LAN, advertises the permitted subnet and optionally enables discovery. An enrolled phone or laptop can then reach authorized LAN services.

Ordinary casting from the same Wi-Fi still works as usual. Native multicast casting menus are not guaranteed over LTE or a routed WireGuard network. Tunnelbun's unicast discovery is not a universal Chromecast proxy.

## Verify and remove

![Devices inventory shows enrollment and observed connectivity](assets/screenshots/devices.png)

Recent handshake and received bytes plus an actual permitted service request establish useful connectivity. If the handshake is missing, check the reachable UDP endpoint, firewall and gateway readiness; see [Get unstuck](troubleshooting.md).

To retire the device, revoke its identity in My devices and remove its local profile. Verify access is denied. A static profile does not independently poll the controller, so enforcement depends on the managed gateway or separately refreshed peers.
