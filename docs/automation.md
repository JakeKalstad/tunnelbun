# Agents and automation

[Handbook](README.md) · [REST/MCP](controller-automation.md) · [GPU and confinement](managed-gpu.md)

> **Before you start:** choose a trusted runtime, network and a separate agent profile. Done when your workload reports its actual state and denied network access is verified.

Tunnelbun separates the agent's network identity, workload lifecycle and API
credential. Enrolling an agent does not grant controller administration.
Choose interactive isolation for trusted local development, or a managed
workload for persistent restricted execution.

![Agents inventory and registration](assets/screenshots/agents.png)

## Interactive isolated agent

Use a ready gateway and an authorized network. For a restricted agent network,
enable restrictions before enrolling the agent and grant only necessary
services. Open **AI assistants & automation**, choose isolated agent setup
and download a new agent profile. Follow the generated commands on the
Linux host (WireGuard, nftables and installed runtime required):

```sh
sudo tunnelbunctl agent-vpn create ai-agent
sudo tunnelbunctl agent-vpn run ai-agent -- /path/to/hermes
sudo tunnelbunctl agent-vpn status ai-agent
```

Use the actual executable and profile path. No global internet default route
should exist in the namespace. If running a local model in the same namespace,
both processes can use its loopback endpoint. A model on another machine
requires an explicit permitted VPN service.

Interactive mode provides IP network isolation, **not** filesystem, process,
credential or Unix socket isolation. Use a dedicated unprivileged OS user and
stronger sandbox/VM for untrusted code. Do not pass host Docker sockets,
credentials or privileged file descriptors to agents.

To remove the local namespace, stop its processes, then run:

```sh
sudo tunnelbunctl agent-vpn remove ai-agent
```

Revoke the associated device independently in My devices.

## Persistent managed workload

Install a noninteractive, trusted runtime under a root-owned path such as
`/opt/hermes/bin/hermes`. Use a fresh profile and dedicate each workload
its own network identity. Replace the example address with an authorized
destination reachable through that profile.

```sh
sudo tunnelbunctl agent-vpn deploy research auto \
  --allow 10.203.2.1/32 -- /opt/hermes/bin/hermes
sudo tunnelbunctl agent-vpn managed-status research
sudo tunnelbunctl agent-vpn logs research
```

Without an allow-list, outbound IP traffic is limited to loopback and
assigned VPN DNS. Approved destinations can themselves relay data, so assess
them independently. Use the resource and GPU options in
[managed GPU and confinement](managed-gpu.md). Secrets use
`--credential NAME=PRIVATE_FILE`, not process arguments. Runtime labels do
not install/translate applications.

Local lifecycle:

```sh
sudo tunnelbunctl agent-vpn stop research
sudo tunnelbunctl agent-vpn start research
sudo tunnelbunctl agent-vpn destroy research
```

Stop disables boot start, while destroy removes the local service/profile
but retains its application state for administrator review. Destroy does not
revoke the associated device or API credential. Archive/remove retained
standard state only after verification and never reuse a name over old state.

## Manage from the controller

The **Agents** workspace manages locally provisioned allow-listed workloads
through a separate execution-host credential, not arbitrary remote commands.
Register the host and copy its one-time ID/token to the host's private
configuration. Verify the controller public CA.

On the execution host, install the opt-in poller from the current checkout:

```sh
sudo install -d -m 0755 /usr/local/lib/tunnelbun
sudo install -m 0755 deploy/execution-host.py /usr/local/lib/tunnelbun/
sudo install -m 0644 deploy/tunnelbun-execution-host.{service,timer} /etc/systemd/system/
sudo install -d -m 0750 /etc/tunnelbun
sudo touch /etc/tunnelbun/execution-host.json
sudo chmod 0600 /etc/tunnelbun/execution-host.json
sudoedit /etc/tunnelbun/execution-host.json
```

Populate the root-owned file with your registration coordinates and exact
existing workload names; do not replace a live configuration blindly.

```json
{
  "url": "https://controller.local:8443",
  "id": "HOST_ID",
  "token": "HOST_TOKEN",
  "ca": "/usr/local/share/tunnelbun/ca.crt",
  "workloads": ["research"]
}
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now tunnelbun-execution-host.timer
sudo systemctl start tunnelbun-execution-host.service
sudo journalctl -u tunnelbun-execution-host.service -n 30 --no-pager
```

Refresh Agents; reported actual state and requested state are separate.
The poller reconciles approximately every 15 seconds; reports older than a
minute are unknown. Stale workloads cannot be started remotely. A host
revocation requests local stop/boot-disable on the next authenticated
rejection; a disconnected host cannot receive it. For immediate termination,
stop it locally and verify the service has ended. Revoke VPN and REST/MCP
credentials separately, and disable the timer/remove its private config if
retiring the host. Remote lifecycle actions are not proof of termination.

## Use an agent with MCP

Issue a separate least-privileged key under **AI assistants & automation**.
Keep the token in a secret manager and treat the model as untrusted:
client-side approval is required for consequential mutations. Start with
read-only discovery and sample calls in [REST and MCP](controller-automation.md).

## Where next?

[Create an API/MCP key](controller-automation.md), or [inspect confinement](managed-gpu.md).
