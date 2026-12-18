# Managed NVIDIA workloads

Managed workloads run as dedicated dynamic users in separate WireGuard, mount and IPC namespaces. The controller can reconcile start/stop of locally provisioned workloads through the authenticated execution host; it does not remotely install software or execute shell commands. See [execution-host.md](execution-host.md) for the Agents dashboard.

## Host preflight

Install a trusted runtime and pre-download models into root-owned, runtime-readable directories, for example `/opt/vllm` and `/opt/models/model`. Do not run executables from a user-writable checkout. Use Linux AMD64/ARM64, systemd with cgroup v2 CPU/memory/process controllers, WireGuard, nftables and Landlock. The capability report probes the actual kernel ABI and reports NVIDIA inventory, not a promise of runtime compatibility:

```sh
tunnelbunctl agent-vpn capabilities
tunnelbunctl agent-vpn gpu-list
```

The physical NVIDIA GPU UUID, not its CUDA ordinal, is the deployment selector. The inventory marks active/pending MIG devices as unassignable. Exactly one physical GPU per workload is supported. The GPU is reserved across **managed workloads on this host** until successful destruction, including while stopped. Deploying another workload with the same UUID or physical device mapping fails. Reservations are checked again when restoring the network. There is no automatic selection of a different GPU after reboot, driver updates or a hardware change.

Load NVIDIA UVM on the host first if necessary (`sudo modprobe nvidia_uvm`). A dynamic user receives only the video, render or dedicated `tunnelbun-gpu` supplementary groups actually required by the selected character nodes. If the device is not accessible through its existing world permissions or one of those groups, configure a trusted host udev policy; the launcher never widens device modes or grants an arbitrary host group. The exact physical node, control node and UVM node must be root-owned, distinct character devices with the expected major/minor mapping. Their visibility and actual read/write opens are checked inside the worker before executing the runtime. CPU-only workloads have no NVIDIA device grants.

## Deploy inference

Choose a separate downloaded agent profile. The following example permits an explicitly authorized client to reach TCP 8000. Replace the UUID, client address and model path. Set memory for host RAM requirements, not GPU VRAM. The `--read-path` is required for model assets outside the executable's root-owned runtime bundle.

```sh
sudo tunnelbunctl agent-vpn deploy inference auto \
  --runtime vllm --gpu GPU-UUID \
  --memory-mib 8192 --cpu-percent 400 --tasks-max 256 \
  --scratch-mib 512 --shm-mib 2048 \
  --read-path /opt/models/model \
  --allow CLIENT_IP/32 --listen 8000 \
  -- /opt/vllm/bin/vllm serve /opt/models/model --host 0.0.0.0 --port 8000
```

The default `--ipc strict` blocks new standalone UNIX-domain sockets. The vLLM profile sets `VLLM_ENABLE_V1_MULTIPROCESSING=0` to request single-engine operation in versions that honor it, plus `VLLM_RPC_BASE_PATH` pointing to private scratch, offline Hugging Face access and disabled vLLM usage statistics. This is not a guarantee that all versions of vLLM can run without pathname sockets. If the runtime requires UNIX-domain sockets, use `--ipc private` **only on a kernel reporting Landlock ABI 9 or newer**. Private mode confines pathname and abstract UNIX sockets to the workload's Landlock domain; it does not grant access to host service sockets. It fails closed on older kernels. This preserves compatibility with strict CPU agents and compatible single-process runtimes without silently degrading security.

For persistent disk limits on a host with systemd 258+ and enabled project quotas, append `--state-mib 4096` before `--`. The worker will not launch unless the actual hard block and inode limits are verified. See [p0-confinement.md](p0-confinement.md) for details, including limitations on older systems.

```sh
sudo tunnelbunctl agent-vpn managed-list
sudo tunnelbunctl agent-vpn managed-status inference
sudo tunnelbunctl agent-vpn logs inference
```

Enrol a separate VPN device for each workload and grant TCP 8000 in the restricted gateway policy. Pipkin, Hermes and LangGraph may run CPU-only under their own independent managed profiles and point their model provider to the inference workload's VPN address. Configure credentials as files using `--credential NAME=PRIVATE_FILE`; do not place secrets in command arguments. Runtime labels do not install software or translate arbitrary application configuration. No automatic model downloads, remote shell or host-level Docker access are introduced.

## Boundaries and verification

CPU percent is relative to one logical CPU; memory MiB limits host RAM, not VRAM. Defaults are CPU 400%, RAM 4096 MiB, 512 tasks, private scratch 256 MiB each and shared memory 1024 MiB (scratch defaults are clamped to configured RAM). Scratch and shared memory count towards the workload's cgroup memory usage. Swap is disabled. The worker verifies namespace identities, cgroup controls, capability/ seccomp status, and private temporary mount size and inode limits. These are runtime checks rather than merely generated unit settings.

The unit retains `PrivateDevices` and exposes explicit character nodes through `BindPaths` and `DeviceAllow`. CUDA_VISIBLE_DEVICES is a selection hint, not a security boundary. GPU driver control and UVM devices are shared; other host processes (including a display server) can still use the GPU. The reservation is not an exclusive kernel hardware allocation, hard VRAM quota, MIG partition or hostile multi-tenant boundary. Use dedicated VMs/hosts for adversarial tenants. Physical GPU telemetry on the Agents dashboard is whole-device telemetry, not per-workload usage. A missing or inaccessible device prevents execution. Live NVIDIA driver, CUDA, NVML, systemd mount/cgroup and model-serving tests remain required on target hardware.

To apply new generated service policies to an existing local deployment, stop it, back up state, destroy it and redeploy with a fresh name and profile. Destroy retains application state and refuses unsafe name reuse. No controller data migration or automatic service migration is required for this development checkpoint. Stop does not release a GPU reservation. The execution host will not reconcile a workload marked for retirement.

Run `make test-agent-vpn` for the nonprivileged suite. The live Landlock checks skip when the required ABI is unavailable; mocked inventory and quota tests do not establish hardware enforcement. Complete the live checklist in [p0-confinement.md](p0-confinement.md) before production deployment.
