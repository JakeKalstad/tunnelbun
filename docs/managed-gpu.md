# Managed GPU and confinement reference

[Agents](automation.md) · [Private AI](v1-ai-quickstart.md) · [Release readiness](production-readiness.md)

This guide applies to **native Linux managed workloads**, independent of
the Kubernetes Private AI wizard. Use a supported Linux systemd host with
cgroup v2 CPU/memory/process controllers, WireGuard, nftables and suitable
Landlock kernel support. Runtimes and model assets must be installed in
trusted root-owned paths.

```sh
tunnelbunctl agent-vpn capabilities
tunnelbunctl agent-vpn gpu-list
```

Select the physical NVIDIA GPU UUID rather than a CUDA index. One physical
GPU may be assigned per managed workload; reservation stays in place while
stopped and is released on successful destruction. Active/pending MIG
devices are not assignable. CPU-only workloads receive no NVIDIA grants.
The worker verifies expected device character nodes and access before
launch, and does not widen permissions. Load NVIDIA UVM on the host if
necessary and use trusted host udev policy.

## Example: restricted model server

Use an independent agent profile and replace UUID, model path and client
address with actually authorized values:

```sh
sudo tunnelbunctl agent-vpn deploy inference auto \
  --runtime vllm --gpu GPU-UUID \
  --memory-mib 8192 --cpu-percent 400 --tasks-max 256 \
  --scratch-mib 512 --shm-mib 2048 \
  --read-path /opt/models/model \
  --allow CLIENT_IP/32 --listen 8000 \
  -- /opt/vllm/bin/vllm serve /opt/models/model --host 0.0.0.0 --port 8000
```

Grant only the intended client TCP 8000 in restricted network access.
The native workload denies other new IP input/output/forwarding through its
namespace policy. Runtime-specific secrets use `--credential NAME=PRIVATE_FILE`.
Resource constraints are validated at runtime; RAM limits are not VRAM quotas.

| Control | Meaning |
|---|---|
| `--memory-mib` | Host cgroup RAM ceiling; swap disabled |
| `--cpu-percent` | CPU quota, 100% = one logical CPU |
| `--tasks-max` | Process/thread count limit |
| `--scratch-mib`, `--shm-mib` | Private scratch/shared memory bounds (count toward RAM) |
| `--state-mib` | Optional persistent quota, requires systemd 258+ and actual enabled project quotas |
| `--ipc strict` | Default: blocks new standalone Unix-domain sockets |
| `--ipc private` | Requires Landlock ABI 9+; limits Unix sockets to the workload domain |

Strict mode does not silently downgrade. Some vLLM runtimes need private
IPC; use a compatible runtime and supported kernel. The dedicated dynamic
user, private namespace and process controls are checked before launching;
each restart rebuilds the default-deny policy. Existing units need reviewed
redeployment to acquire new confinement directives. Preserve standard
state and reserve GPUs intentionally.

## Verify and retire

```sh
sudo tunnelbunctl agent-vpn managed-list
sudo tunnelbunctl agent-vpn managed-status inference
sudo tunnelbunctl agent-vpn logs inference
sudo tunnelbunctl agent-vpn zdr-status inference
```

The last command is relevant to a strict native deployment and reports host
control metadata, not proof of client retention or model privacy. Exercise
denied routes, host sockets/files, other credentials, device visibility,
limits, restart and reboot. A permitted service can relay traffic.
GPU selection is not hardware partitioning, a VRAM quota or hostile-tenant
isolation; shared driver nodes and host processes can still use a GPU.
Physical telemetry is not per-process measurement. Use dedicated VMs/hosts
for hostile tenants. No certification is implied by local preflight.

Stop and destroy through the named local service lifecycle in [Agents](automation.md).
Revoke the VPN identity separately. Strict workloads require retirement,
not unverified persistence or fallback.
