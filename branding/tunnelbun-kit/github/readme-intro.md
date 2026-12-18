<!-- Integrate this introduction into the existing README; preserve operational instructions and safety notes. Copy kit assets to brand/tunnelbun/ or adjust paths deliberately. -->

<p align="center">
  <img src="brand/tunnelbun/assets/github/readme-banner.png" alt="Tunnelbun — self-hosted private networking, powered by WireGuard" width="100%" />
</p>

# Tunnelbun

**One private mesh for your compute, storage, comms, and AI.**

Tunnelbun (formerly Meshgate) is a self-hosted WireGuard controller and private networking dashboard built in Go. Connect your computers and phones, invite authorised people, manage optional DNS filtering, and give isolated Linux AI processes their own private-network identity — with guided setup instead of a maze of configuration screens.

## What you can do

- **Connect devices:** managed Linux agents and standard WireGuard mobile/desktop clients.
- **Reach your network:** configure a gateway and explicitly approved LAN routes.
- **Filter DNS requests:** optional DNS-based browsing protection against listed advertising, tracking and malware domains; not universal ad blocking.
- **Manage access:** built-in OIDC, local accounts and groups, LDAP import and scoped access controls.
- **Talk privately:** browser-based WebRTC rooms for messages, voice and video, subject to connectivity and membership requirements.
- **Bring your AI assistants:** isolated Linux process networking and independently scoped REST/MCP credentials.
- **Connect infrastructure:** single-host k3d Kubernetes API networking and opt-in inventory, not cross-host cluster orchestration.

## Getting started

Start with [QUICKSTART.md](QUICKSTART.md). New Debian/Ubuntu hosts can use the existing `./deploy/quickstart.sh`; existing installations should use the documented upgrade procedure rather than reinstalling. See the quickstart for certificate trust, gateway setup, device onboarding and connection verification.

## Release status

The supplied README identifies V21 RC3 as a hardened release candidate, **not approved for production**. Follow the current [production readiness guide](docs/production-readiness.md) and [operational handoff](docs/operations-rc3.md). Remote connectivity still depends on reachable WireGuard endpoints; automatic NAT traversal and a general internet exit node are not implemented. Do not imply independent security certification, guaranteed privacy or universal DNS filtering.

<!-- Keep the original installation, upgrade, troubleshooting, architecture, limitations and licensing sections below. Verify all relative paths and current release labels against the checkout. -->
