# AI agents & automation

Tunnelbun separates **network membership** from **management access**. An agent can use the private network without being allowed to change it. A management key alone does not enrol a WireGuard peer.

## Start a private agent

Upgrade the controller and installed CLI with `make upgrade`. Open **AI agents & automation → Set up isolated agent**. Choose a ready gateway network, give the agent a device name, and download its private profile. Use a separate network with only the peers and LAN routes you intend the agent to reach. The profile is a credential; the launcher tightens permissions on an owned regular profile to `0600`; store it privately, do not share it with the model, and do not reuse it for multiple simultaneously running devices.

On the target Linux machine, install `tunnelbunctl` from the dashboard's matching architecture bundle if it is not already installed. The wizard includes commands. WireGuard kernel support, `wireguard-tools`, `iproute2`, `python3`, `util-linux` and sudo are required. You do not need to enrol the host as a managed device. Use the verified controller CA, not an insecure download.

```sh
sudo tunnelbunctl agent-vpn create ai-agent
sudo tunnelbunctl agent-vpn run ai-agent -- hermes
```

The first command lists downloaded `tunnelbun-agent-*.conf` profiles and asks you to choose one. An explicit path is also supported:

```sh
sudo tunnelbunctl agent-vpn create ai-agent "$HOME/Downloads/tunnelbun-agent-ai-agent-ABC123.conf"
```

Use the actual filename. If Hermes is in a virtual environment, supply its absolute executable path. The application starts as the invoking non-root user, with a minimal environment and GPU supplementary groups where available. To supply non-secret environment settings use `env NAME=value command`; configure API secrets in the application's normal private config or secret manager rather than the command line. The host's sudo and Docker groups are not inherited, except if configured as the user's primary group; use a dedicated unprivileged OS account for more separation.

### Local model server

Start your installed model server in the same namespace in another terminal. Model files and dependencies must already be available; this runtime does not download or install Hermes/vLLM.

```sh
sudo tunnelbunctl agent-vpn run ai-agent -- /path/to/venv/bin/vllm serve /path/to/local-model --host 127.0.0.1 --port 8000
```

Configure Hermes to use its OpenAI-compatible endpoint `http://127.0.0.1:8000/v1`. Both processes must be inside the same namespace to share this loopback. A separately enrolled model server can instead bind its VPN address and be reached by authorised peers, subject to gateway routing and firewall policy.

### Verification and removal

```sh
sudo tunnelbunctl agent-vpn status ai-agent
sudo tunnelbunctl agent-vpn run ai-agent -- ip route
sudo tunnelbunctl agent-vpn run ai-agent -- ip -6 route
sudo tunnelbunctl agent-vpn run ai-agent -- curl --connect-timeout 5 https://tunnelbun.local:8443/healthz
```

The HTTPS example assumes Tunnelbun DNS is assigned and the controller is reachable on the selected network; trust the correct CA first. No ordinary default route should be present. A recent WireGuard handshake is evidence of connectivity, not proof all application services are reachable. Stop the processes before removing the namespace (including before `make uninstall`):

```sh
sudo tunnelbunctl agent-vpn remove ai-agent
```

Revoke the associated static device separately in **My devices**. Local removal alone does not revoke its VPN credential. Namespace state is not a persistent systemd workload: after reboot, remove stale local state and recreate from the saved profile. If gateway routes, key or endpoint change, generate a new profile and revoke the old device.

### Isolation boundaries

Linux creates the WireGuard interface in the host's namespace and moves it to the agent namespace. WireGuard retains its encrypted UDP socket in the birth namespace. Only WireGuard and loopback exist in the agent namespace; there is no physical interface, veth or default route. The host network is not modified except for creation of the WireGuard socket and namespace. DNS is taken from the VPN profile; absent DNS uses loopback without ordinary fallback. This is IP network isolation, not a hostile-code sandbox: the invoking user's filesystem, Unix sockets, GPU, credentials and application privileges may still be reachable. Do not give an untrusted agent sudo, Docker access, host proxy sockets or privileged file descriptors. For hostile workloads use a dedicated OS account plus container/VM filesystem and process isolation. A permitted VPN service may itself proxy traffic. Public model APIs and internet tools are not reachable directly; use a deliberately permitted service or local inference if needed. Existing static profiles can keep earlier LAN routes until replaced, although gateway policy still controls forwarding.

## API and MCP

Open **AI agents & automation → Create access key**. Select one network and expiry (1–30 days). Copy the key once into the agent's secret manager. Keys are stored hashed and may be revoked in the workspace. V18 keys must be reissued after upgrading to V19; keys are now bound to the issuing account version. Password, identity and group changes invalidate earlier keys. Active key names must be unique within each network. Requests are limited to 120 per minute per key and 16 concurrent automation operations per controller. Each request checks the current user's network access; network-operator grants also require current administrator rights. A network key cannot operate other networks or issue more keys. Non-admin personal keys list only their owner’s devices and cluster inventory and cannot read access-policy inventory; administrator and explicitly administrator-issued service keys keep their scoped network inventory access. Use direct native controller HTTPS (the server rejects cleartext and mismatched Host/Origin). Trusted reverse-proxy termination is not supported by this initial endpoint.

| Scope | Tools |
|---|---|
| Read | `network_status`, `list_devices`, `cluster_inventory`, `dns_policy` |
| Devices | Read plus `enroll_device`, `revoke_device` for own static devices |
| Network operator (admin only) | Devices plus `set_dns_policy` for the selected network |

There is no arbitrary shell execution, Docker socket, Kubernetes admin credential or root management tool. Kubernetes inventory may be stale or unavailable. Device enrolment requires an existing ready gateway, returns public config and address, and expects a locally generated WireGuard public key; it does not return private or node polling tokens. The browser's separate download flow uses the existing server-generated static profile mechanism. Device revocation requires its exact ID as `confirm`; DNS policy replacement requires `confirm` equal to the selected network ID and both domain-list strings. These are explicit arguments, not human-in-the-loop approval. Use read-only keys unless unattended mutations are intended. DNS application may lag until the gateway refreshes.

REST tools are discoverable via `GET /api/v1/automation/tools`. Call them with `POST /api/v1/automation/<tool>` and a JSON object (empty `{}` for read tools). Use a private CA file and bearer header. Example for a trusted local terminal:

```sh
read -rsp 'Tunnelbun API key: ' TUNNELBUN_KEY; echo
curl --cacert /usr/local/share/tunnelbun/ca.crt \
  -H "Authorization: Bearer $TUNNELBUN_KEY" \
  -H 'Content-Type: application/json' \
  -d '{}' https://tunnelbun.local:8443/api/v1/automation/network_status
unset TUNNELBUN_KEY
```

MCP is available at `https://tunnelbun.local:8443/mcp`. Configure a client supporting Streamable HTTP and custom bearer headers, with the public CA trusted by that client. This implements a stateless, JSON-response subset of the 2025-11-25 protocol: `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`. The initial handshake also negotiates the 2025-06-18 and 2025-03-26 common request subset. This is not a full conformance claim. No SSE, batching, stdio bridge, OAuth discovery or 2026-07-28 protocol support in this release. Hermes configuration syntax varies by version; use the transport, URL and authorization header in its MCP server settings. Do not disable TLS verification. No external MCP SDK dependency is needed on the controller.

Example discovery (use the same CA and key as above):

```sh
curl --cacert /usr/local/share/tunnelbun/ca.crt \
  -H "Authorization: Bearer $TUNNELBUN_KEY" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"tunnelbun-test","version":"1"}}}' \
  https://tunnelbun.local:8443/mcp
```

Then send `notifications/initialized` (no ID), `tools/list` and `tools/call` with a new JSON-RPC ID and `MCP-Protocol-Version: 2025-11-25` header. Tool calls return JSON-encoded text content and `isError`. Grant keys only to trusted clients; a key does not depend on source IP and can be used anywhere the trusted HTTPS listener is reachable.

## Persistent restricted workload (RC2; staging only)

Use this mode for an independently managed CPU or NVIDIA workload. It is not the same as the interactive `create` / `run` mode. Install the runtime and any models in a root-owned, readable location such as `/opt`; the service gets a dedicated dynamic system user and private persistent application state, not your login account or home directory. The application must be noninteractive. Do not place tokens in command-line arguments. GPU devices are unavailable by default; explicitly assign a physical GPU as described in [managed-gpu.md](managed-gpu.md). Interactive prompts, host sockets and ordinary home-directory virtual environments remain unavailable in managed mode. Use the existing interactive mode only for trusted development where those resources are required.

Choose and download a **new independent agent profile** in the dashboard. Do not reuse an active WireGuard private key on two devices. On a Linux systemd host with `nftables`, WireGuard tools and the current installed CLI:

```bash
# Example; replace address and runtime path with actual values from your network.
# auto prompts you to choose a profile from Downloads; alternatively supply a path.
sudo tunnelbunctl agent-vpn deploy research auto \
  --allow 10.203.2.1/32 -- /opt/hermes/bin/hermes
sudo tunnelbunctl agent-vpn managed-status research
sudo tunnelbunctl agent-vpn logs research
```

With no `--allow`, only loopback and assigned VPN DNS (port 53) are permitted. Each `--allow` is an explicit IPv4 or IPv6 CIDR contained within the downloaded profile's routes; it permits outbound traffic to that destination. Use host prefixes wherever possible. `--listen PORT` also permits inbound TCP on that port from the same allowed peer ranges, and requires at least one `--allow`. All other new ingress, egress and forwarding are dropped by namespace-local nftables. This is **local policy**, not network-wide gateway authorization; DNS and authorized application endpoints can still relay data. The host administrator is trusted.

```bash
sudo tunnelbunctl agent-vpn stop research       # also disables reboot start
sudo tunnelbunctl agent-vpn start research      # enables reboot start
sudo tunnelbunctl agent-vpn destroy research    # stops and removes local service and profile
```

Destroy preserves the systemd application StateDirectory for recovery and blocks reuse of that name until the retained data has been explicitly archived and removed by a host administrator; it does not revoke the static device. Revoke the device separately in My devices. Recreating a workload is a local administrative action. The saved static profile is not automatically updated when gateway routes or keys change. Do not reuse a namespace across different trust domains. Separate managed vLLM and agent services need separate identities. GPU selection and credential-file injection are implemented; live runtime and device isolation verification remain release gates.

### OpenAPI and monitoring

`GET /api/v1/automation/openapi.json` returns an OpenAPI 3.1 document based on the current key's scopes. `GET /api/v1/automation/metrics` returns Prometheus text gauges for enrolled and managed devices, fresh health and infrastructure reports, and reported clusters. Both require the same network-scoped bearer authorization as the REST tools; revoked or expired keys fail closed. Use a read-only key per monitored network and trust the private CA in the scraper. An observed healthy cluster is not proof of remote reachability. Do not publish these endpoints anonymously.

### RC3 gateway policy and runtime credential files

For a dedicated restricted network, have an administrator enable **Network access** on a fresh verified gateway before enrolling other devices. Add directional TCP/UDP service grants, then independently configure the managed workload's namespace policy. `access_policy` is a read-only, network-scoped REST/MCP tool available to administrators and administrator-issued service keys. Exact static enrolment retries recover the existing public configuration when the gateway is ready; revoked credentials cannot be revived. See [RC3 operations](operations-rc3.md) for credential-file deployment with `--credential NAME=PRIVATE_FILE`, `rotate-credential`, `restart`, safe gateway replacement and limitations. Managed GPU and private IPC options are described in [managed-gpu.md](managed-gpu.md). Never downgrade a controller with restricted networks.

### Enterprise scope and audit enforcement

REST and MCP share the same tool authorization catalog. Invalid or unknown scopes and ungranted tools are denied; service keys are read-only. Authenticated tool attempts and outcomes enter the persistent network audit history without arguments or bearer credentials. Unknown tool names are recorded generically. An unavailable audit write blocks new tool execution; an outcome write failure after a mutation does not undo that mutation. See [checkpoint 02](enterprise-hardening-02.md) for the release and operational gates.

### Controller-wide automation
New explicit administrator scopes support controller-wide inventory and
operational workflows without expanding existing network keys. See
[Controller automation](controller-automation.md) for the exact workflow
coverage, safety boundaries, upgrade requirements and dedicated acceptance
suite.
