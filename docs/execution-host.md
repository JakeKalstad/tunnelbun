# Managed agents: host lifecycle preview

The Agents workspace is administrator-only. It manages **existing, locally provisioned** workloads, not arbitrary remote programs. The controller stays unprivileged. Each execution host has a separate revocable bearer credential, unrelated to VPN or MCP credentials. HTTPS is mandatory. A host can report only its own inventory and retrieve only its own desired state. The root operator explicitly chooses which existing workloads may be managed. No runtime paths, arguments, credentials or shell instructions travel through the lifecycle API.

## Setup

1. Deploy a persistent workload using the existing agent connection wizard and `tunnelbunctl agent-vpn deploy`. Choose a restricted network and explicitly grant permitted services. New deployments have a random generation identity. For workloads created before this release, redeploy with a new name (or explicitly initialise a generation file under the root-owned workload directory using `sudo sh -c 'umask 077; openssl rand -hex 16 > /var/lib/tunnelbun-agent-vpn/bunagent-NAME/generation'` once; do not overwrite an existing generation).
2. Sign in as an administrator and open **Agents**. Register a host and copy its one-time displayed ID and token. Transfer the controller CA securely and verify its fingerprint. On the controller the exported CA is `/usr/local/share/tunnelbun/ca.crt`.
3. On the execution host, install the opt-in polling service from the checkout:

```bash
sudo install -d -m 0755 /usr/local/lib/tunnelbun
sudo install -m 0755 deploy/execution-host.py /usr/local/lib/tunnelbun/execution-host.py
sudo install -m 0644 deploy/tunnelbun-execution-host.{service,timer} /etc/systemd/system/
sudo mkdir -p -m 0750 /etc/tunnelbun
sudo touch /etc/tunnelbun/execution-host.json
sudo chmod 0600 /etc/tunnelbun/execution-host.json
sudoedit /etc/tunnelbun/execution-host.json
```

Use this JSON, replacing placeholders, including the HTTPS port when applicable:

```json
{
    "url": "https://controller.local:8443",
    "id": "HOST_ID",
    "token": "HOST_TOKEN",
    "ca": "/usr/local/share/tunnelbun/ca.crt",
    "workloads": ["inference", "research"]
}
```

Ensure this file is owned by root. The names must match locally deployed services. Enable polling:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now tunnelbun-execution-host.timer
sudo systemctl start tunnelbun-execution-host.service
sudo journalctl -u tunnelbun-execution-host.service -n 30 --no-pager
```

Refresh Agents. Desired state is separate from systemd's actual state. Reports older than one minute are displayed as unknown; stale workloads cannot be started remotely, but their last known generation may be stopped. Start/stop are reconciled at approximately 15-second intervals (longer on slow hosts). Stop disables systemd boot enablement; remote start starts the service but does not persistently enable it. Failed services require local investigation; the poller does not continuously restart failed workloads. Local changes may be reversed by subsequent reconciliation; remove the workload from the allowlist to return it to local control. Disable the timer to immediately stop polling. Revoking a host marks its workloads stopped and invalidates its host credential. On the next authenticated HTTPS rejection (401/403), an upgraded poller requests stop and boot-disable for all locally allowlisted managed services. A disconnected host cannot receive this instruction; use the local stop command for immediate intervention. Queued systemd jobs are not proof of termination. Revoke VPN devices and automation keys independently. Remove the config and register a new host to rotate credentials.

## Runtime profiles

Use locally installed, root-owned executables; no automatic installer or remote command generation is provided. Pipkin/Hermes/LangGraph can be CPU-only consumers of vLLM or Ollama over explicitly permitted VPN TCP services. Use `tunnelbunctl agent-vpn gpu-list` to select a UUID for inference. Add `--runtime pipkin`, `--runtime hermes`, `--runtime vllm`, `--runtime ollama` or `--runtime langgraph` to label the workload (this does not install or configure the runtime). System RAM limits are not VRAM quotas. Each physical GPU is reserved to at most one managed workload on a host until destroy. The dashboard reports assigned physical GPU utilisation and VRAM totals when NVIDIA telemetry is available. Shared-device readings are not per-process measurements. The trusted host polling service requires host device visibility for this measurement; workload device isolation remains unchanged. See `managed-gpu.md` for resource flags. Avoid exposing model endpoints beyond the restricted network.

## Security and outstanding work

Host and desired state records are stored in the existing transactional network registry; administrative lifecycle changes enter the audit history. Reports are bounded to 64 workloads per host and 128 registered hosts; revoked hosts count toward the cap. Host reporting writes a snapshot every poll, so scalability needs further work. Generation changes reset desired state to prevent name reuse from applying old commands. Local administrators are trusted; this is not a hardened multi-tenant scheduler. The poller validates complete responses and uses fixed systemctl verbs and unit names. No redirects, proxies or insecure TLS fallback are allowed. Runtime core dumps are disabled in new service units. Retiring workloads are excluded from inspection and reconciliation, and generation is rechecked under the host lock before submitting fixed jobs. Existing workloads require redeployment for new confinement directives.

Remaining: remote restart with replay-safe acknowledgements, boot enablement control, live log streaming with secret handling, actual application and VPN health probes, per-workload GPU utilisation, runtime profile deployment UI, replay-safe MCP OAuth/approval, and live privileged integration verification. Managed private IPC and opt-in project quotas are available on supported hosts; see [p0-confinement.md](p0-confinement.md) for requirements and remaining isolation boundaries. No arbitrary remote shell is planned.

## ZDR host evidence

For newly provisioned strict AI workloads, `sudo tunnelbunctl agent-vpn
zdr-status NAME` checks active host settings without collecting payloads.
An upgraded poller returns only verified/unverified host control metadata;
it is not persisted and does not verify the remote model or Pipkin client.
Existing custom-managed vLLM ZDR deployments must be stopped and redeployed
with the strict wizard flags before claiming host controls are verified.
See [private AI quick start](v1-ai-quickstart.md).
