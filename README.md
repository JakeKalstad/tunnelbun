<p align="center">
  <img src="branding/tunnelbun-kit/assets/github/readme-banner.png" alt="Tunnelbun" width="100%" />
</p>

# Tunnelbun

Tunnelbun is a self-hosted WireGuard controller for connecting devices, private networks, Kubernetes development clusters and AI agents. It includes a web dashboard, built-in identity management, DNS filtering and browser-based messaging, voice and video calls.

## What would you like to set up?

- [Access your home network from your phone or laptop](#connect-your-home-network)
- [Block advertising and tracking domains](#enable-dns-filtering)
- [Create a private Kubernetes cluster](#create-a-kubernetes-cluster)
- [Deploy applications to Kubernetes](#deploy-applications-to-kubernetes)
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

If the resolver is stopped or a DNS refresh failed, run `make dns-repair`
from the current checkout on the gateway. Tunnelbun tests new configurations
before installing them; if optional DNS-SD advertisements are rejected, it
retries without those advertisements while keeping DNS filtering and hostname
records. See `sudo journalctl -u tunnelbun-dns-refresh -n 30 --no-pager` for
the recovery status. A rejected core DNS policy is never installed.

DNS filtering cannot reliably block YouTube video ads, first-party ads or applications using their own encrypted DNS. It does not automatically configure every device on your LAN.

### Resolve LAN names on mobile data

WireGuard transports unicast IP traffic, not the native mDNS broadcast domain. Enable **DNS** and **LAN discovery** on the gateway. Upgrade the gateway, then run:

```sh
sudo systemctl start tunnelbun-dns-refresh.service
sudo tunnelbunctl doctor
sudo tunnelbunctl discover
```

A phone's static WireGuard profile must contain the gateway's overlay DNS address in **DNS servers**, and its overlay and LAN subnets in **Allowed IPs**. Edit an existing profile rather than creating extra enrolled devices. The WireGuard **Endpoint** must also be reachable from LTE; a private LAN endpoint normally is not.

Recent, validated mDNS service hosts are mirrored into unicast DNS as both `device.local` and `device.home.arpa` (the latter avoids multicast-only handling of .local). DNS-SD PTR/SRV/TXT records under home.arpa now support wide-area service browsing. An optional overlay mDNS responder supports native QU or legacy queries from compatible clients; unknown hosts and stock mobile Cast menus are not bridged. See [mobile notifications and remote discovery](docs/mobile-discovery-push.md). The controller's canonical .local hostname is preserved, with its separate verified local record; do not substitute an alias for the HTTPS/OIDC origin. If a mobile resolver refuses unicast .local entirely, a planned migration to a stable ordinary DNS origin is required for the controller itself. See the in-app **Local HTTPS** guide for tests.

## Create a Kubernetes cluster

Create a single-host k3d development cluster, with or without a Tunnelbun VPN.

1. Install Docker Engine 28+, k3d v5, compatible kubectl and Python 3 on your Linux machine.
2. Open **Kubernetes → Create local cluster** for a loopback-only API. For private API access from other enrolled devices, select an enrolled host instead (run `sudo tunnelbunctl cluster-report` on that host first).
3. Choose a name. The default one-server cluster needs no separate worker. Review advanced network ranges and API port only if you need to change them.
4. Run the generated script as your ordinary Docker-enabled user. It checks prerequisites and network overlaps, creates the cluster, verifies nodes and prints the exact local kubeconfig and connector commands.
5. Click **Connect to Applications**, register the connector, and export the printed kubeconfig and run the connection-specific command from your Tunnelbun checkout. Keep the connector running.

The local option does not install a VPN agent or API proxy. Mesh API access is optional and uses a separate least-privilege kubeconfig. The controller never receives the Docker socket or cluster-admin kubeconfig. This creates a single-host development cluster, not cross-host Kubernetes or HA.

## Deploy applications to Kubernetes

Use the **Applications** dashboard to deploy databases, message brokers and custom containers into an existing Kubernetes cluster (including kind, Minikube or k3d).

1. Open **Kubernetes → Applications → Connect a cluster** and register a connector.
2. On the Kubernetes management computer, run the connection-specific launch command from the registration page as your normal user. Paste the registration token once at the hidden terminal prompt and open the printed one-time authorisation link; it opens your selected registration directly.
3. Choose a detected cluster from the dropdown. Verify the controller public CA and approve creating a dedicated namespace and persistent connector service. No more terminal prompts are required for this connection. Use **Check connection and continue** to follow progress. The advanced terminal-only command is available for remote management hosts. For an existing connection, **Local connection settings** opens the assistant for checks, renewal, GPU reporting and stopping the service. Lock the assistant or close its terminal when finished. Browser authorisation expires after four hours.
4. Refresh Applications. Choose PostgreSQL, Redis, RabbitMQ, MariaDB, NATS, NGINX, Memcached or Custom container. Accept the recommended settings and automatically generate database credentials, or select an existing Secret. Search public Docker Hub repositories and choose a version if you want a different image.
   Existing connectors can enable create-only Secret permissions from **Local connection settings → Open local assistant → Enable generated application credentials**.
5. Monitor readiness and use the dashboard to scale, stop, restart, update or remove applications. Persistent volumes and Secrets are retained on removal.

Services are private ClusterIP endpoints. To publish one to specific enrolled devices, stop the connector on its enrolled Linux management host and run:

```sh
python3 deploy/cluster-apps.py --connector-id CONNECTOR_ID enable-mesh
python3 deploy/cluster-apps.py --connector-id CONNECTOR_ID run
```

Replace `CONNECTOR_ID` with the ID shown in connection details. Select the host's WireGuard device and confirm the namespace. In **Applications → Publish to private mesh devices**, choose a port and the authorised devices. Connect using the displayed mesh IP or, with gateway DNS enabled, a name such as `postgres.tb-apps.apps.home.arpa:15432`. Private publications expire if the controller stops confirming them and are removed on controller restart. Manual local and SSH forwarding remain available. Generic applications are standard-retention; controller strict ZDR blocks their changes and managed mesh leases.

See [the complete application guide](docs/cluster-applications.md) for Secret creation, token renewal, security boundaries and troubleshooting.

## Private chat, voice and video

1. Connect both devices to a reachable Tunnelbun network and grant both users membership.
2. Open **Messages & calls** (`/rtc`) on each device. Select your own enrolled device, enter a known username (and optionally a device name), then choose Voice call, Video call, Live chat or Send message. Only administrators can browse the device directory. Incoming invitations appear automatically on the open page.
3. Choose another device on the same network. Select **Invite to private room** for live chat or calls, or **Send to inbox** for an offline text message.
4. The recipient opens their device inbox, refreshes and opens the invitation. Both participants join, optionally enabling the microphone or camera. Alternatively, create and share a manual room link as before.
5. For offline messages, the recipient reads them in the browser and selects **Mark read & remove**. Managed Linux devices can also poll and acknowledge messages:

   ```sh
   sudo tunnelbunctl inbox
   sudo tunnelbunctl inbox -ack MESSAGE_ID
   ```

A recent check-in indicates a browser is open, not verified network reachability. Background Web Push is optional; it sends generic activity alerts without message text. See [mobile notifications and remote discovery](docs/mobile-discovery-push.md). Browser device selection is account-authorized, not hardware-attested. Room links do not grant network membership; targeted invitations additionally restrict the recipient account. Trusted HTTPS and browser media permissions are required.

WebRTC carries live messages and media; the controller keeps bounded signaling state in memory, not live chat history or recordings. Offline inbox bodies are separately stored encrypted at rest in the controller database, expire after seven days (hourly cleanup), and are readable by the controller. ZDR disables inbox delivery and retrieval; live invitations remain transient. Browser routing may use the LAN rather than WireGuard.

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

**Kubernetes:** Open **Private AI** from the dashboard or select **Pipkin + vLLM** in Applications. Prepare or connect a GPU cluster directly from that flow, choose a model by name from Hugging Face or a suggested starting point, and review the deployment. Tunnelbun resolves the model commit and image digests, suggests resource limits, provisions a fresh private namespace and model PVC, and verifies NVIDIA CUDA and available GPU memory before downloading weights. The actual deployment is launched with your trusted local kubeconfig; track real progress, stop/retire sessions and resume standard deployments in the dashboard. No cluster-admin credential is sent to the controller.

**New to GPU clusters?** Open **Kubernetes → GPU setup** and register a GPU connection, run the connection-specific `make provision-local-gpu` command from the registration page as your normal Linux user. Approve any required initial host preparation, enter the registration token once at the hidden prompt and open the printed one-time authorisation link. If GPU host preparation is already complete, use the alternate connection-specific `make provision-local` command shown there. Create the workspace, then connect it in the browser; GPU verification is included. The guided helper checks the driver and Docker, offers NVIDIA Container Toolkit installation on Ubuntu/Debian, creates a separate GPU-enabled Minikube development cluster, waits for GPU registration and guides connector registration and startup. Existing Kind, k3d and Minikube clusters are not replaced. Docker restarts and privileged installation require explicit local confirmation before the browser session starts. For an existing cluster, select it in GPU setup to inspect registration and optionally enable read-only aggregate GPU reporting. The deployment still requires its own CUDA, networking and retention preflight.


Pipkin releases are discovered automatically from its public GitHub Container Registry, with the newest stable version selected by default. No GitHub token or container URL is needed. Advanced administrators can override the catalogue using `TUNNELBUN_AI_PIPKIN_IMAGES` and `TUNNELBUN_AI_VLLM_IMAGES`. In **Manage workspaces**, check a reported official Pipkin digest against releases and generate a reviewed local standard-mode update or rollback command. Strict sessions must be retired and recreated instead. Standard pod replacement may discard workspace files; export them first. See [the guided Kubernetes workflow](docs/v1-ai-quickstart.md#deploy-from-the-kubernetes-application-catalogue) for registry requirements, privacy and lifecycle controls.

**Managed Linux VPN workload:**

Use a local model server for code and agentic workflows without requiring a hosted inference API.

1. Connect the intended Linux execution host to the private network. For cluster deployment, open **Kubernetes → GPU setup** to prepare a GPU-enabled cluster or check an existing one.
2. Open **Private AI** in the dashboard, expand **Advanced deployment options**, and choose **Managed Linux VPN workload**.
3. Select the private mesh and a pinned Hugging Face model appropriate for the available hardware.
4. Review and run the generated deployment commands on the selected host. The controller does not execute these commands automatically.
5. Use the generated Pipkin configuration to connect [Pipkin](https://github.com/JakeKalstad/pipkin) to the private vLLM endpoint. Alternatively, use the local model server directly from an authorised client or configure Hermes to use that endpoint.
6. Verify inference from the authorised client and verify that unapproved clients cannot reach the model service.

For strict native managed-host workloads, install the separate native Pipkin ZDR release before running the advanced wizard. Model downloads and hardware/runtime prerequisites must be satisfied. See [private AI quick start](docs/v1-ai-quickstart.md) and [automation](docs/automation.md) for the generated commands and runtime requirements.

## Zero data retention

Open **Data retention** to configure controller ZDR intent and opt individual managed workloads into ephemeral application state. Use **Private AI** for the strict Pipkin/vLLM workflow.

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

### Keep a cluster connection running

After connecting a cluster using the dashboard's connection-specific command, accept the persistent local service option. You can close the terminal and return to the dashboard to check readiness. The service runs as your management user, renews its scoped Kubernetes token, and starts when your user service manager runs. Keep the checkout in place. Unattended startup before login requires separately configured systemd lingering.

### Enterprise hardening checkpoint

See [Enterprise hardening checkpoint 01](docs/enterprise-hardening-01.md) for
the kernel-enforced mesh lease, managed worker startup checks, online
backup and restore, and account credential revocation/MFA recovery procedures.
Complete the live acceptance gates before promoting this release.

See [Enterprise hardening checkpoint 02](docs/enterprise-hardening-02.md)
for signed release candidates, mandatory security scans, independent review,
automation audit and host revocation, and the repeatable local scale harness.

See [Enterprise hardening checkpoint 03](docs/enterprise-hardening-03.md)
for the remote-access workspace, standard mesh connection hints, audited
restricted service grants and built-in operational runbooks.
