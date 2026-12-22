<p align="center">
  <img src="internal/control/web/bun-192.png" alt="Tunnelbun" width="112" />
</p>

# Tunnelbun

Connect your devices, private networks, Kubernetes applications and AI agents
without handing your infrastructure to a third-party control plane. Tunnelbun
combines a self-hosted WireGuard controller, identity management, DNS filtering,
private application access and scoped REST/MCP integrations.

![Tunnelbun home dashboard](docs/assets/screenshots/overview.png)

## Get started

On a clean, trusted Debian or Ubuntu host with systemd and sudo access, open
the extracted source checkout and run:

```sh
./deploy/quickstart.sh
```

Open the HTTPS address printed by the installer (normally
`https://<hostname>.local:8443`). Verify and trust its public CA before signing
in. See [installation and first sign-in](docs/getting-started.md).

## What can I do?

| Goal | Guide |
|---|---|
| Connect a phone, desktop or TV | [Connect a device](docs/connect-device.md) |
| Access home or office devices, filter DNS | [Networking](docs/networking.md) |
| Connect a cluster and deploy an application | [Compute & Apps](docs/cluster-applications.md) |
| Run a private model and Pipkin, with standard or ZDR retention | [Private AI](docs/v1-ai-quickstart.md) |
| Manage agent workloads | [Agents](docs/automation.md) |
| Build integrations or use MCP | [REST and MCP](docs/controller-automation.md) |
| Send messages or call another device | [Messages & calls](docs/device-messaging.md) |
| Something went wrong | [Get unstuck](docs/troubleshooting.md) |
| Manage access, back up or uninstall | [Operations](docs/operations.md) |

[Full documentation index](docs/README.md) · [Development](DEVELOPMENT.md) ·
[Release readiness](docs/production-readiness.md)

**Release status:** V23 RC5 is a staging release candidate. Live hardware,
networking, recovery, interoperability and independent security review gates
remain before production promotion. No blanket ZDR or hostile-tenant isolation
claim is made.
