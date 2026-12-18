<p align="center">
  <img src="branding/tunnelbun-kit/assets/github/readme-banner.png" alt="Tunnelbun" width="100%" />
</p>

# Tunnelbun

Tunnelbun is a self-hosted WireGuard controller for connecting devices, private networks, Kubernetes development clusters and AI agents. It includes a web dashboard, built-in identity management, DNS filtering and browser-based messaging, voice and video calls.

## What would you like to set up?

- [Access your home network from your phone or laptop](#connect-your-home-network)
- [Block advertising and tracking domains](#enable-dns-filtering)
- [Create a private Kubernetes cluster](#create-a-kubernetes-cluster)
- [Chat or make video calls between devices](#private-chat-voice-and-video)
- [Run Hermes or another isolated AI agent](#run-an-isolated-ai-agent)
- [Run Pipkin with a local vLLM model](#run-pipkin-and-vllm)
- [Configure zero data retention](#zero-data-retention)
- [Develop Tunnelbun](DEVELOPMENT.md)

## Install Tunnelbun

Use a trusted Debian or Ubuntu machine with systemd, sudo access and an internet connection for downloading dependencies. A laptop, home server or dedicated Linux host can run the controller. Start with a clean extracted source release.

```sh
./deploy/quickstart.sh
```

The installer installs missing dependencies, builds the controller and Linux agents, prompts for an administrator password and starts the HTTPS service. Open the URL printed by the installer, normally `https://<hostname>.local:8443`, and sign in as `admin`.

### Trust your controller

Verify the public certificate fingerprint against the installer output:

```sh
openssl x509 -in /usr/local/share/tunnelbun/ca.crt -noout -fingerprint -sha256
```

On Ubuntu, install the verified CA if you trust it:

```sh
sudo install -m 0644 /usr/local/share/tunnelbun/ca.crt /usr/local/share/ca-certificates/tunnelbun.crt
sudo update-ca-certificates
```

Import the same public CA into browsers or phones that require separate trust configuration. On Android, search Settings for **Install CA certificate**. Some applications reject user-installed CAs and require publicly trusted HTTPS. Never distribute private authority files, databases or device keys, or disable TLS verification.

The controller uses mDNS for its default hostname. Keep the hostname stable because it is also the OIDC issuer. If using a firewall, allow HTTPS and mDNS only on the intended trusted LAN; use your actual interface and subnet. For example:

```sh
sudo ufw allow in on wlp4s0 from 192.168.0.0/24 to any port 8443 proto tcp
```

This example is not a universal firewall configuration. Avahi also requires local multicast UDP 5353.

## Connect your home network

Use this setup to reach devices on your home LAN from an enrolled laptop or phone.

1. Open **Overview → Home or office network → Set up a private network** and give the network a name.
2. Choose **Set up gateway**. Select the Linux machine connected to your home LAN and its physical network endpoint, rather than a Docker or loopback address.
3. Run the generated gateway installation block on that machine and approve its enrolment in the browser. If it is already enrolled, select the existing agent.
4. Under **Routing & DNS**, select the gateway and its actual LAN subnet. Enable DNS filtering or discovery if wanted, then save.
5. Run the commands under **Apply** on the gateway and refresh **Verify** until local readiness is reported. Review any generated firewall rules before applying them.
6. Open **Connect a device** and choose the device platform and network.

For Android, install the official WireGuard app. Import the downloaded configuration or scan the private WireGuard configuration QR from within the app. An invitation QR opens the onboarding website instead. Use a separate configuration for each device and keep it private. For desktop clients, use the corresponding platform onboarding instructions.

**Verify:** enable the tunnel, check **Devices** for a recent handshake and traffic counters, and try reaching a permitted LAN service. Local gateway readiness alone does not prove connectivity.

For access away from home, the WireGuard endpoint must be reachable from the remote device; public UDP reachability or router port forwarding may be necessary. The controller must also be reachable when onboarding or managing devices. Automatic NAT traversal is not implemented. Ordinary internet traffic remains split-tunnel; Tunnelbun is not a general internet exit node.

Optional LAN discovery can help locate services; the Linux mDNS proxy is experimental and does not guarantee remote Chromecast casting.

## Enable DNS filtering

1. On your gateway network, enable DNS filtering under **Routing & DNS**.
2. Run the generated DNS setup commands on the gateway and refresh **Verify**.
3. Connect a client and open **DNS protection** (`/dns`) to view observed queries, blocks and list freshness.
4. Run the generated DNS test commands and test browsing from the client.

To also filter browsing on the Linux gateway itself (systemd-resolved):

```sh
sudo tunnelbunctl dns-local
# Optional: persist the local preference
sudo tunnelbunctl dns-local -persist
# Undo
sudo tunnelbunctl dns-local -off
```

Tunnelbun uses maintained domain lists and network-specific allow/block rules. Metrics are rolling five-minute snapshots. Raw DNS query logs remain in the gateway journal by default; set `TUNNELBUN_DNS_LOG_QUERIES=false` using the documented DNS environment configuration if needed. See `deploy/tunnelbun.dns.env.example`.

DNS filtering cannot reliably block YouTube video ads, first-party ads or applications using their own encrypted DNS. It does not automatically configure every device on your LAN.

## Create a Kubernetes cluster

Create a k3d development cluster on an enrolled Linux machine and access its Kubernetes API privately from other authorised mesh devices.

1. Connect the Linux host to a Tunnelbun network using the gateway/device setup above.
2. Install Docker Engine 28+, k3d v5, compatible kubectl and Python 3 using their upstream instructions.
3. On the selected host, report its capabilities:

   ```sh
   sudo tunnelbunctl cluster-report
   ```

4. Open **Kubernetes** (`/clusters`), select the host, and configure the cluster name, server/worker counts and API port. Review the proposed pod, service and Docker CIDRs for overlaps.
5. Download the generated creation script and run it on that host as your trusted Docker-enabled user:

   ```sh
   bash "$HOME/Downloads/tunnelbun-k3d.sh"
   kubectl get nodes
   ```

   Adjust the download path if necessary. The script requests sudo for the private API proxy.
6. From a second enrolled device, use a separately provisioned least-privilege kubeconfig pointing to `https://<overlay-ip>:<port>` with the actual cluster CA. Verify access from the mesh and confirm it fails from a non-mesh device.

The API is published locally and proxied over the selected WireGuard interface. The controller never receives the Docker socket or cluster-admin kubeconfig. Optional inventory and new-cluster OIDC configuration are available in the dashboard.

This creates a single-host k3d cluster, not a multi-host Kubernetes cluster. Cross-host pod routing, automatic workload ingress, existing-cluster OIDC migration and host-level HA are not provided.

## Private chat, voice and video

1. Connect both devices to a reachable Tunnelbun network and grant both users membership.
2. Open **Messages & calls** (`/rtc`), select the network and create a room.
3. Share the room link. The recipient signs in using a separate authenticated browser session.
4. Both participants join. Enable the microphone or camera if desired; text chat works without either.
5. Send a message, then test audio and video.

Room links do not grant network membership. Trusted HTTPS and browser media permissions are required. WebRTC carries messages and media; the controller keeps bounded signaling state in memory, not chat history or recordings. Browser routing may use the LAN rather than WireGuard.

### If a direct connection fails

A private coturn relay is optional. On the co-located controller/gateway with a live overlay IPv4 address:

```sh
sudo apt install coturn nftables
# Only if the distribution coturn service is unused:
sudo systemctl disable --now coturn.service
make turn-setup
# Restart the controller to load its relay configuration.
make turn-check
make turn-status
```

Both devices must reach the private relay. Keep it off the public internet. `make turn-check` tests STUN only; create a new room, select **Relay only** on both devices and exchange a message to verify TURN before testing media. See the in-app handbook at `/docs` for firewall and permission troubleshooting.

## Run an isolated AI agent

Give a Linux AI process its own VPN identity and restrict the network services it can reach.

1. Create or select a ready gateway network. For a dedicated restricted agent network, enable restrictions under **Network access** before enrolling other devices and grant only required services.
2. Open **AI agents & automation → Set up isolated agent**.
3. Follow **Network → Run agent → Verify** and download the agent profile.
4. On the Linux host with the current `tunnelbunctl` and Hermes already installed, run:

   ```sh
   sudo tunnelbunctl agent-vpn create ai-agent
   sudo tunnelbunctl agent-vpn run ai-agent -- hermes
   ```

5. Verify the agent can reach its authorised services and cannot reach unapproved destinations. Configure its model endpoint to be reachable through the assigned routes.

Interactive mode isolates networking, not the filesystem. The agent has no ordinary internet access through this mode. REST/MCP credentials are separately scoped; a VPN identity does not grant API permissions.

For persistent managed CPU or NVIDIA workloads, use the managed execution host workflow and installed root-owned runtimes. See [agent setup and automation](docs/automation.md), [execution hosts](docs/execution-host.md) and [managed GPU workloads](docs/managed-gpu.md).

## Run Pipkin and vLLM

Use a local model server for code and agentic workflows without requiring a hosted inference API.

1. Connect the intended Linux execution host to the private network. For cluster deployment, first prepare a GPU-enabled Kubernetes cluster.
2. Open **AI quick start** in the dashboard.
3. Select the private mesh or Kubernetes deployment workflow and a pinned Hugging Face model appropriate for the available hardware.
4. Review and run the generated deployment commands on the selected host. The controller does not execute these commands automatically.
5. Use the generated Pipkin configuration to connect [Pipkin](https://github.com/JakeKalstad/pipkin) to the private vLLM endpoint. Alternatively, use the local model server directly from an authorised client or configure Hermes to use that endpoint.
6. Verify inference from the authorised client and verify that unapproved clients cannot reach the model service.

For strict retention workloads, install the separate native Pipkin ZDR release before running the wizard. Model downloads and hardware/runtime prerequisites must be satisfied. See [private AI quick start](docs/v1-ai-quickstart.md) and [automation](docs/automation.md) for the generated commands and runtime requirements.

## Zero data retention

Open **Data retention** to configure controller ZDR intent and opt individual managed workloads into ephemeral application state. Use **AI quick start** for the strict Pipkin/vLLM workflow.

The strict workflow checks Pipkin retention status and a zero-swap scope. Strict vLLM disables request/access logging and prefix caching and applies ingress-only firewall rules. The cluster ZDR workflow uses a temporary loopback-only GPU Job.

ZDR is not a blanket guarantee covering host journals, external model providers, backups or arbitrary agent runtimes. Complete the [retention verification drills](docs/v1-ai-quickstart.md) before processing sensitive data.

## Manage and troubleshoot your installation

The dashboard includes local users/groups, LDAP import, OIDC and scoped access controls. The in-app handbook is at `/docs`.

From the source checkout:

```sh
make status
make doctor
make upgrade
make reset-password
```

Upgrade preserves supported relational state and credentials; brief downtime is expected. Do not re-enrol devices to fix a DNS or handshake problem. If needed, inspect `sudo wg show` and `sudo journalctl -u tunnelbunctl -n 50 --no-pager`. For controller logs use `sudo journalctl -u tunnelbun -n 50 --no-pager`.

## Release status

V23 RC5 is a staging release candidate, not approved for production. Fresh relational SQLite schema 4 is the default; PostgreSQL is selectable. Legacy JSON, snapshot databases and unencrypted relational development state are unsupported. See [persistence](docs/dual-database.md), [production readiness](docs/production-readiness.md) and [RC5 operations](docs/operations-rc5.md). Live interoperability, recovery drills and independent security review remain release gates.

For building, testing and contributing, see [DEVELOPMENT.md](DEVELOPMENT.md).
