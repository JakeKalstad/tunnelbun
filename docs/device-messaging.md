# Messages & calls

[Handbook](README.md) · [Networks](networking.md) · [Identity](identity-security.md)

> **Before you start:** two enrolled accounts/devices on an authorized network and trusted HTTPS. Done when both can join, communicate, and leave the room.

Connect two devices to an authorized network. Sign in to the controller using
trusted HTTPS on both browsers. Open **Messages & calls**.

![Messages and calls workspace](assets/screenshots/messages.png)

1. Select your enrolled device; if only one is eligible it may be selected automatically.
2. Enter the exact username and optionally their device name. Choose Voice call, Video call, Live chat or Send message. Only administrators can browse the device directory.
3. The recipient opens their inbox or communication page and accepts the invitation. Both participants must join before enabling media.
4. For an offline message, read it and select **Mark read & remove** when finished.

Incoming invitations are transient and expire. Without JavaScript, refresh
manually for incoming updates; live WebRTC chat and media require JavaScript.
Device selection is account-authorized rather than hardware-attested.
A room link does not confer network membership. Standard-mode inbox bodies
are encrypted at rest but readable by the controller, expire after seven
days and are removed on acknowledgment or relevant revocation. Strict ZDR
disables stored inbox posting/retrieval; it does not erase old backups.
Web Push can send generic alerts without message content where configured.

Managed devices can poll/acknowledge messages:

```sh
sudo tunnelbunctl inbox
sudo tunnelbunctl inbox -ack MESSAGE_ID
```

## Calls not connecting?

Check both browsers' HTTPS trust, enrollment, membership and media
permission. WebRTC peer paths may use LAN instead of WireGuard; for VPN-only
communication, verify and enforce transport paths. A reachable WireGuard
gateway is not proof media can connect.

If needed, configure a private coturn relay on the intended co-located
controller/gateway with a live overlay address. Install coturn and nftables
and follow the **Administration → RTC relay** instructions:

```sh
make turn-setup
make turn-check
make turn-status
```

Restart the controller to load the reviewed relay configuration when
directed. The STUN check is not proof of a successful TURN allocation.
Verify relay-only text/audio/video from two real clients and check that
unauthorized relay access fails. No public general-purpose relay is offered.

## Where next?

[Check network reachability](networking.md) or [get unstuck](troubleshooting.md).
