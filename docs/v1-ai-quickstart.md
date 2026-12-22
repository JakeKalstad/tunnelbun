# Private AI quick start and zero data retention

Tunnelbun deploys approved self-hosted inference and connects Pipkin without
bundling or modifying the separate Pipkin project. Use the **native ZDR Pipkin
release** for strict deployments; an older installation fails the preflight.

## Choose the deployment

Open **Private AI** from the dashboard or the Pipkin + vLLM application card. Both lead to the same guided Kubernetes workflow: prepare or connect a GPU cluster, select a public Hugging Face model using search, review automatically resolved immutable inputs, and launch. ZDR is the wizard default; Standard is available unless the controller requires ZDR. The native managed-host and manual Kubernetes forms are intentionally under **Advanced deployment options**.

### Managed Linux network (advanced)

Expand **Advanced deployment options** in Private AI and select **Managed Linux VPN workload**.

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

Open **Kubernetes → GPU setup** when setting up a local GPU for the first time.
Run this from your Tunnelbun checkout, as your normal Linux user with Docker
and kubectl access:

```sh
python3 deploy/gpu-setup.py create
```

The helper detects the NVIDIA driver, checks Docker GPU access, offers signed
NVIDIA Container Toolkit installation on Ubuntu/Debian, repairs a missing official repository keyring or source after checking existing files, and asks before
restarting Docker. It creates a separate Minikube GPU profile with Calico and
a loopback HTTPS API, a dedicated kubeconfig, and verifies GPU registration.
Follow the printed connector setup/run commands using the Private AI connection screen. Use its printed kubeconfig export before launching the reviewed deployment. It never
deletes or retrofits existing Kind/k3d clusters, changes drivers, lowers BPF
hardening, or globally changes the default Docker runtime. If a partial
creation fails, inspect the profile before retrying; select a fresh name with
`--profile ai-lab` if desired.

For an existing cluster, select it on the GPU setup screen. Copy the generated
inspection command, and optionally enable the dedicated connector's read-only
node-list permission. The connector sends aggregate counts only; zero ready
GPUs blocks Private AI review, and unavailable reporting is not treated as
zero. Use the same kubeconfig as the connector (add `--kubeconfig PATH` if
needed). Native/production GPU nodes and multi-host mesh GPU provisioning
remain administrator-managed. This helper is for local development, not a
security or ZDR certification.

In Private AI, select the connected GPU-ready cluster, choose a public model,
review digest-pinned images and resources, and let the wizard provision the
dedicated namespace and model PVC. The generated local deployment verifies
GPU scheduling and CUDA before downloading weights. It still needs a private
HTTPS API and trusted Kubernetes runtime, CNI and images. vLLM needs `hf`,
`python3`, shell, GPU drivers and the privacy options; Pipkin needs its
native ZDR build and basic POSIX utilities.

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
workspace. Use the current Pipkin release to import ZIPs, files or directories, apply approved changes within its private session, and explicitly download files to your device before retirement. No persistent workspace PVC is attached to ZDR. The inference deployment itself does not create clusters or configure distributed inference.

**Standard:** the existing two-Deployment path uses a private model Service
and network policies, with a localhost port-forward to Pipkin. It retains
workspace files, Pipkin configuration, reviews, and conversations in a separate 5 GiB ReadWriteOnce claim named `tunnelbun-workspace`. The model PVC is unchanged. The Pipkin Deployment uses Recreate to avoid two replicas writing the same claim during release changes. Stopping or replacing the pod preserves this claim; deleting the namespace removes it (the storage class reclaim policy also determines the underlying volume lifetime).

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

### Deploy from the Kubernetes application catalogue

1. Connect a GPU-enabled local or mesh Kubernetes cluster with the Applications connector. Start the upgraded connector using its existing private configuration. The guided wizard lists only fresh, healthy connectors that report an HTTPS API on loopback or within a known mesh prefix.
2. Pipkin is automatically discovered from the public `ghcr.io/jakekalstad/pipkin` package. Tunnelbun lists stable `vMAJOR.MINOR.PATCH` releases newest-first (up to 20) and caches successful discovery for five minutes. Use **Refresh versions** to check again; if version discovery is unavailable, the official `latest` tag can be resolved on review instead. No registry credentials are required for public images. An administrator can optionally replace the catalogue using comma-separated versioned public Docker Hub/GHCR references or reviewed immutable digests in `/etc/tunnelbun/control.env`:
   
   ```sh
   TUNNELBUN_AI_VLLM_IMAGES=vllm/vllm-openai:v0.14.0
   TUNNELBUN_AI_PIPKIN_IMAGES=ghcr.io/jakekalstad/pipkin:v0.22.0
   ```
   
   Restart the controller after changing the overrides. Arbitrary mutable latest tags are rejected; only the official Pipkin latest alias is allowed as a discovery fallback. No mutable tag is emitted in a deployment. For private registries provide a reviewed digest and arrange local pull access; no credentials are sent through the controller. A tag or digest is not an attestation. Review image provenance, runtime compatibility and native ZDR support before confirmation. The registry resolver uses anonymous scoped pull tokens, bounded requests and no redirects. If resolution fails, deployment is blocked.
3. Open **Applications → Pipkin + vLLM**. Choose a reported cluster, search Hugging Face by model name or choose one of the suggested models. A pasted public model URL also works. The wizard resolves the exact commit and checks public, non-gated safetensors model metadata. Search and resolution query public services from the controller; no prompts or workspace data are sent. Review the licence.
4. Choose standard or ZDR retention. Model metadata provides conservative system RAM, context, storage, and free VRAM estimates; these are not a compatibility guarantee. Unknown model sizes use defaults and are marked unknown. Change settings in Advanced only if needed. GPU readiness is checked on the management host against Kubernetes node allocatable resources, then a scheduled probe checks actual CUDA and free VRAM with the selected image. Later pod placement and memory requirements may differ, and VRAM for KV cache depends on context, architecture and runtime.
5. Review the deployment, confirm the pinned inputs, and run the generated script with the correct local kubeconfig. It verifies the exact reported API URL and TLS configuration, creates a new restricted namespace and storage claim, checks the GPU runtime, downloads the model, and starts the applications. It will not overwrite an existing namespace. Model files persist on the PVC. Namespace/PVC creation remains an explicitly local administrative operation, not a controller-side cluster-admin action.
6. Click **Track live deployment status** before running the script, or enter the namespace under **Manage a deployed AI workspace** later. The script installs a named-resource Role/RoleBinding for the existing connector service account. The connector reports only the bounded phase and mode, not logs or application data. Refresh the dashboard to see actual GPU probe, model download, startup and readiness stages. The connector may report an empty workspace between stages; use terminal output for precise error messages.
7. Open Pipkin at `http://127.0.0.1:8787` on the management machine when the port-forward reports readiness. Standard mode can be stopped, resumed and reopened locally from the management section; ZDR sessions can only be retired, not resumed. The UI stop command deletes fixed-name Jobs with identity preconditions or scales only the two standard Deployments via their scale subresource. Stopping during provisioning is best-effort; interrupt the original launcher as well. No remote deletion of PVCs, namespaces or Secrets is permitted. If the connector is stale or offline, use the local fallback commands. Tracking and queued operations are memory-only, bounded to eight namespaces per connector; re-track after a controller restart. Lifecycle audit metadata is retained. No ambiguous job is replayed.
8. To change a Pipkin release, open **Manage workspaces**, select a ready tracked workspace, and use **Check Pipkin versions**. The upgraded connector reports only the official pinned image reference (never custom registry names or application data). Compare releases by digest. For standard deployments, the wizard generates local update and rollback commands that check the connected kubeconfig, namespace ownership and retention label, and atomically test the existing image and resource version before changing only the Pipkin container image. You must explicitly confirm in the terminal. No connector patch privilege is added. Export important workspace files first. New standard workspaces use persistent storage, but older deployments may have an emptyDir, and replacing those pods discards their files. Rollback does not recover deleted data. For strict sessions, retire the old session and launch a new one with the desired release; in-place image changes are not offered.
9. Verify enforcement before sensitive use: Kubernetes readiness is not a ZDR certification. The CNI must enforce NetworkPolicy, nodes and container runtimes must satisfy swap/retention controls, and images must be reviewed. Strict runtime controls remain fail-closed. If setup fails, inspect the new namespace before retrying; never remove a namespace containing needed data.

The legacy manual cluster and Linux VPN workflows remain available. The guided path supports IPv4 loopback or known mesh API endpoints; DNS-only API addresses and gated models are not automatically provisioned.

### Moving from a legacy standard workspace

Existing running pods are not changed or restarted by a controller upgrade.
Check the actual storage before updating a Pipkin image:

```sh
kubectl --context YOUR_CONTEXT -n YOUR_NAMESPACE get deployment tunnelbun-pipkin \
  -o jsonpath='{.spec.template.spec.volumes[?(@.name=="workspace")]}'
```

If this reports `emptyDir`, keep the workload running while you export any
important project files. For a full local snapshot of a **standard** workspace,
pause use of Pipkin and run the following with the same verified kubeconfig
and namespace. The snapshot may contain confidential content; protect it.

```sh
umask 077
kubectl --context YOUR_CONTEXT -n YOUR_NAMESPACE exec deployment/tunnelbun-pipkin -- \
  tar -C /workspace -czf - . > pipkin-standard-backup.tar.gz
tar -tzf pipkin-standard-backup.tar.gz
```

Only use the archive if both commands succeed. Do not run this in ZDR mode.
Create a new standard workspace using the current wizard and import the source
projects using Pipkin's upload controls. The full archive is an operator-held
backup, not an automatic restore or migration of review history. Once the new
workspace is verified, remove the old namespace using its guided cleanup.
Pre-staged advanced standard deployments also require a dedicated namespace
explicitly labeled `tunnelbun.io/ai-managed=true`,
`tunnelbun.io/ai-retention=standard`, and
`pod-security.kubernetes.io/enforce=restricted`; the storage helper otherwise
refuses to create or adopt a claim.
