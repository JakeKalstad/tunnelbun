# Private AI quick start and zero data retention

Tunnelbun deploys approved self-hosted inference and connects Pipkin without
bundling or modifying the separate Pipkin project. Use the **native ZDR Pipkin
release** for strict deployments; an older installation fails the preflight.

## Choose the deployment

Open **AI quick start**, choose a network and workload target, and select a
public Hugging Face model at an exact 40-character Git commit. ZDR is the
wizard default; Standard is available unless the controller requires ZDR.

### Managed Linux network

1. Prepare a managed gateway/mesh. Download a dedicated model WireGuard profile.
   Select that model device and the separate client that will run Pipkin.
   If the network is restricted, grant the client TCP 8000 to the model.
2. On the NVIDIA host, run `tunnelbunctl agent-vpn gpu-list` and
   `tunnelbunctl agent-vpn capabilities`. Choose a GPU UUID and compatible
   root-owned vLLM runtime at `/opt/vllm/venv/bin/vllm`. The wizard can install
   a selected vLLM version using reviewed binary wheels. Model weights are
   downloaded from the public repository before starting inference.
3. Choose strict IPC (ABI 3+) or explicitly choose private socket IPC (ABI 9+)
   on a compatible kernel. CUDA/vLLM versions may require private sockets;
   no automatic relaxation takes place. The script verifies the selected
   capability and vLLM privacy flags before downloading the model.
4. Run the model deployment block. It selects local safetensors, disables
   request/stat/access logging and prefix caching, starts offline without
   credentials, and permits only the selected client to initiate TCP 8000
   connections. ZDR vLLM rejects arbitrary extra arguments, remote code flags,
   alternate cache connectors, DNS and new outbound VPN traffic. Model and
   deployment metadata persist; request payloads are temporary.
5. Check `sudo tunnelbunctl agent-vpn zdr-status NAME`. The command verifies
   the live unit settings, worker PID/cgroup, zero swap use/limit, null output
   file descriptors, scratch mounts, net namespace and vLLM firewall structure.
   An authenticated execution host reports this limited evidence in Agents.
   A stopped, unsupported or drifted service is unverified; a successful host
   check does not prove inference readiness, application semantics or client
   retention. Verify the model endpoint on the selected client.
6. Install the standalone Pipkin ZDR release or select a reviewed Git commit
   containing native ZDR. Run the generated second block on the client.
   By default the current directory is read-only input (`PIPKIN_WORKSPACE`
   can select another local directory). Source selection is not sent to the
   controller. The script verifies the route source address and runs both
   Pipkin preflight and web launch inside a user systemd scope with
   `MemoryAccounting=yes` and `MemorySwapMax=0`. It supplies only the approved
   endpoint/model and native ZDR environment; no previous config is imported.
   Local core dumps are disabled and an isolated outer tmpfs directory is
   removed on exit. The script reads the native JSON status and checks the
   expected served model before opening the loopback UI. Older Pipkin builds,
   missing kernel capabilities, incorrect endpoints or swap restrictions
   cause failure, not fallback. Open http://127.0.0.1:8787.
   
   Browser, terminal and MCP clients may retain what is displayed. Use a
   trusted client, do not enable payload logging, and do not export results.
   Pipkin's native session lifespan defaults to eight hours. A hard kill
   may prevent cleanup; inspect the isolated tmpfs and retire leftover
   sessions, never wipe arbitrary unrelated files.

### Kubernetes cluster

Use a GPU-ready cluster with a private HTTPS API within the selected mesh,
an existing dedicated namespace, a bound model PVC and digest-pinned vLLM
and Pipkin images. Images must be reviewed and support the required command
line; vLLM needs `hf`, `python3`, shell, GPU drivers and the privacy options.
Pipkin needs its native ZDR build and basic POSIX utilities. Cluster
infrastructure and RBAC are managed via existing Kubernetes screens.

**ZDR:** the namespace must otherwise be empty of workloads, Services and
NetworkPolicies. The script stages the immutable public weights in a separate
download Job, then creates an isolated GPU session Job. Pipkin and vLLM share
loopback within the same Pod, not a model Service or public IP. A deny-all
ingress/egress NetworkPolicy is installed before the Pod starts. Both
containers run non-root, drop capabilities, use RuntimeDefault seccomp,
read-only root filesystems, bounded memory-backed emptyDir scratch, no
service-account token, and core size zero. The model PVC is read-only for
inference. Inference verifies disabled swap or a zero-swap cgroup before
launching. Pipkin performs the native retention preflight; a runtime blocking
Landlock must be fixed through a reviewed supported runtime/security profile,
not by running privileged or bypassing the check. Both applications direct
output to null after startup (preflight diagnostics may remain). Only a
localhost kubectl port-forward provides UI access.

The ZDR Job has an eight-hour absolute deadline, no retries, and TTL cleanup
after termination. Exiting the port-forward requests Job/Pod removal; if
deletion fails, network isolation is retained for manual cleanup. Public model
weights remain on the model PVC. The Pod starts with an empty temporary
workspace, suitable for free prompts; access to source requires a separate
reviewed read-only mount. No cluster creation or distributed inference is
performed automatically.

**Standard:** the existing two-Deployment path uses a private model Service
and network policies, with a localhost port-forward to Pipkin. It retains
normal application state as configured.

The Kubernetes manifest is an implementation of the controls, not a
certification. Live validation requires a trusted CNI that enforces
NetworkPolicy, node/runtime swap and log controls, supported Landlock syscalls,
trusted images and GPU execution. A pod/container runtime may hide its actual
cgroup: the strict preflight fails if it cannot establish no swap. Do not
use sensitive prompts until the drills below pass. Kubernetes administrators
and external infrastructure can still observe data.

## Controller and gateway retention

Set `TUNNELBUN_RETENTION=zdr` in `/etc/tunnelbun/control.env` and restart
`tunnelbun.service`. The controller rejects DNS query reports and avoids
trace export. Existing operational identity, VPN keys, access and audit data
remain persistent; no migration is required.

Upgrade every gateway. Set `TUNNELBUN_RETENTION=zdr` in
`/etc/tunnelbun/dns.env` for local enforcement even if the controller is
unreachable. Run `sudo systemctl start tunnelbun-dns-refresh.service`.
If an existing resolver config logs queries, the refresh stops that
resolver before contacting the controller in local ZDR mode; it restarts
only after obtaining a valid non-logging config. A failed refresh may cause
DNS downtime rather than leaving old query logging active. Verify no
`log-queries` directive. Control intent is not proof that old gateways have
applied it. Historical logs and backups are not erased.

## Verification gates on disposable workloads

- Test controller and local gateway ZDR with synthetic DNS names. Verify
  no new query records or exported traces, and check filtering still works.
  Force failed controller refresh while local ZDR is enabled; an old
  logging resolver must not remain active.
- On the inference host run `sudo tunnelbunctl agent-vpn zdr-status NAME`;
  check the model endpoint on the authorised client, and check an unrelated
  mesh device cannot connect. Confirm no new outbound connections/DNS
  from the isolated model namespace. Verify `/v1/models` and a synthetic
  completion. Check CUDA and selected IPC capability.
- In the native client scope check the status fields
  `mode=zdr`, `volatile_storage`, `filesystem_write_confinement`,
  `configuration_valid`, `provider_allowlist`, and `tracing_disabled`.
  Send a synthetic marker; inspect absence from persistent home, logs,
  tracing and standard output archive directories. Stop and restart; old
  history must not return. Check original source files are unchanged.
- In Kubernetes use a disposable namespace; inspect both containers,
  memory-backed mounts and cgroup limits. Test denied ingress/egress from
  a disposable unrelated pod (the selected CNI must enforce policy).
  Use the loopback port-forward and send a synthetic marker; check container
  logs and model PVC do not contain it. Stop the session and verify Job, Pod,
  tmpfs volumes and network policy cleanup. On unsuccessful cleanup retain
  isolation; remove the Job and Pod before removing the policy.
- Use a deliberately non-ZDR Pipkin build and an incompatible vLLM runtime;
  strict launch must fail. Confirm Standard mode can still be used explicitly.

## Scope

The policy addresses request-content retention, not forensic memory
zeroization or a third-party compliance certification. Core dumps, swap,
logs, telemetry, prefix caching and storage are constrained as described;
host administrators, proxies, inference clients, GPU memory, hypervisors and
upstream services remain separate trust boundaries. Do not enable external
tracing, API proxies or remote model code. Retention does not retroactively
delete existing state or backups. Operational metadata is intentionally
retained. For vLLM option details see the
[official vLLM documentation](https://docs.vllm.ai/en/latest/configuration/engine_args.html).
