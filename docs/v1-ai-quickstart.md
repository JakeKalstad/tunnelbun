# Private AI with Pipkin and vLLM

[Handbook](README.md) · [Compute & Apps](cluster-applications.md) · [Operations](operations.md)

> **Start here:** no separate cluster creation is required if you choose the dedicated GPU workspace. Run the generated commands on the GPU management computer. Done when the printed Pipkin URL opens and a non-sensitive inference request succeeds.

Run a local language model and a browser-based Pipkin workspace on your
own GPU. The controller coordinates the plan and observes bounded status;
the actual administrative launch occurs on the trusted Kubernetes management
computer. It is not a remote shell.

## 1. Choose a workspace

Open **Compute & Apps → Set up Private AI** (or **App catalogue → Pipkin +
vLLM**). Choose **Set up GPU cluster** for a new local cluster or **Connect a cluster** for an existing GPU-capable Kubernetes cluster.

![Private AI starts with the cluster selection](assets/screenshots/private-ai.png)

For dedicated local GPU creation, use a compatible Linux NVIDIA driver,
Docker with GPU support, Minikube, kubectl, Python and adequate disk/RAM.
The helper checks these prerequisites and can guide NVIDIA Container Toolkit
installation on Debian/Ubuntu. Initial privileged changes and any Docker
restart require local consent. It does not weaken kernel BPF hardening,
replace an existing profile, or adopt a different cluster.

![GPU setup and preparation options](assets/screenshots/gpu-setup.png)

Run the command shown for the **selected registration** as the normal
Docker-enabled management user. Use `make provision-local-gpu` if initial
host preparation is required; otherwise the connection-specific
`make provision-local` command. Open the printed one-time local link and
follow [secure pairing](cluster-applications.md#secure-pairing-and-local-connector).
The dedicated profile is normally `tunnelbun-gpu`, using the private kubeconfig
`$HOME/.kube/tunnelbun-tunnelbun-gpu.config`. Do not switch the global
kubectl context to solve a dedicated-config problem.

> **Check before moving on:** the connection is paired, inventory is fresh, and the GPU is reported in the controller. If not, [repair pairing or GPU readiness](troubleshooting.md) instead of creating another workspace.

## 2. Pick the model and retention mode

Choose a reported GPU connection, then search public Hugging Face models.
Review the exact model commit, licence, image digests, available GPU memory,
context size, system RAM and storage. The wizard uses public non-gated
safetensors; the model download and CUDA probe must actually succeed.
Estimates are not a promise that a model fits the assigned GPU. For small
GPUs, choose a small model and a conservative context length instead of
disabling memory checks.

| | Standard | Zero data retention (ZDR) |
|---|---|---|
| Workspace files | New workspaces use a dedicated persistent claim | Ephemeral scratch; explicitly export authorized output only |
| Model files | Pinned model storage retained | Pinned model storage retained; no user data should be written there |
| Lifecycle | Stop and resume; image updates and rollback | Retire and create a fresh session |
| Network | Private service and explicit access | Isolated session, loopback access, enforced retention checks |

![Controller data retention settings](assets/screenshots/retention.png)

Controller ZDR intent and workspace mode have separate scopes. Under strict
controller ZDR, generic standard application changes are blocked. Neither
a checkbox nor Kubernetes readiness certifies zero retention.

## 3. Review and launch

Review the resolved inputs, then select **Prepare deployment and track
workspace**. Run the displayed copyable launch command from the source
checkout on the management host. Keep the original terminal open.

The launcher checks the exact API identity and TLS, namespace ownership,
persistent storage, actual CUDA and free VRAM; stages pinned model weights,
then starts the standard deployment or isolated ZDR Job. It reports bounded
progress to the scoped connector. Watch both the dashboard and terminal.

| Stage | What to expect |
|---|---|
| 1 | Cluster identity, namespace and storage checked |
| 2 | Scheduled GPU probe reports actual memory |
| 3 | Pinned weights downloaded and verified |
| 4 | Model and Pipkin started |
| 5 | Readiness verified and local access available |

Use **Track live deployment status / open workspace** to find the ongoing
deployment or **Manage workspaces** to resume tracking. A finished GPU
probe isn't finished inference. Errors should be inspected before retrying.

## 4. Use Pipkin

When the launcher reports readiness, open its printed loopback URL (normally
`http://127.0.0.1:8787`) **on the management computer**. Use the workspace
upload/import controls to supply files, select them for a review, approve
changes and explicitly apply or export the result. No host home directory is
automatically mounted. An empty initial workspace is normal. Use a compatible
published Pipkin image that supports the workspace lifecycle.

In standard mode, newly created workspace claims survive pod replacement;
verify the actual volume before upgrading an older deployment. In ZDR,
files vanish with the session; make authorized exports before retirement
if your retention policy permits them. Do not upload sensitive data until
the live retention/network gates are satisfied.

If port 8787 is occupied, close the previous **owned** forward or use the
new local access command supplied by the workspace. Don't kill unrelated
processes or expose the listener to the LAN. If a request is rejected for
origin mismatch, open the exact forwarded origin rather than mixing
hostnames, IPs or ports. Do not disable browser security.

## 5. Continue, repair or remove

Reopen **Applications** or **Set up Private AI → Manage workspaces**.
Select the same connector and workspace. Use **Continue deployment in this
workspace** if shown. Recovery revalidates persisted evidence and current
objects; it does not blindly trust old probes. Preserve existing PVCs and
namespaces; inspect conflicting ownership rather than adopting them.

- **Standard:** use Stop, Resume or the local open command. For image changes use the version check and reviewed update/rollback command; export critical files first. Rolling back an image does not roll back data.
- **ZDR:** Stop / retire session terminates the session. Start a new session to use another release. Never resume a retired strict session.
- **Permanent deletion:** expand **Delete workspace and storage permanently**. Stop the original launcher, review the command and run it on the verified host. It deletes the entire owned namespace including model and workspace PVCs; await completion. Stop tracking only is not deletion.
- **Stale connector:** reconnect or renew in Local connection settings; use the supplied local fallback commands when controller-side operations are unavailable.

## Troubleshoot without rebuilding the cluster

Use the generated diagnostics command for the precise context and namespace.
For the default dedicated GPU workspace, read-only checks are:

```sh
CFG="$HOME/.kube/tunnelbun-tunnelbun-gpu.config"
CTX=tunnelbun-gpu
kubectl --kubeconfig "$CFG" --context "$CTX" get nodes \
  -o custom-columns='NODE:.metadata.name,GPU:.status.allocatable.nvidia\.com/gpu'
python3 deploy/gpu-setup.py verify-local --context "$CTX" --kubeconfig "$CFG"
```

If verification fails, inspect the actual profile/container, loopback API
and TLS files. Prefer **Repair workspace connection**; do not disable TLS,
delete the ownership receipt or redirect kubeconfig to an unrelated API.
If Kubernetes is truly absent, use the supported [workspace reset](operations.md#remove-a-local-gpu-workspace).

| Symptom | Next action |
|---|---|
| Pairing unavailable | Verify public CA, controller origin and original registration; check dashboard approval. Legacy registration may require its original token. |
| GPU prereq failed | Run initial GPU host preparation if needed; check driver, Docker GPU support, profile and BPF compatibility. |
| GPU check changed / launch stopped | Reopen the same workspace with Continue; permit verification to rerun. |
| Model rollout timeout | Inspect its container state, model logs and events using the generated diagnostics; avoid copying prompts or project data into support reports. |
| Dashboard unavailable but local service works | Check connector freshness and scoped status authorization. Re-track the exact namespace if needed. |
| Port already in use | Close the existing verified forward or select a permitted alternate port. |

## Verify ZDR before sensitive work

Test actual CNI enforcement, no unauthorized egress, GPU/node swap controls,
Pipkin retention status, strict inference settings and retirement cleanup on a
disposable deployment. Model caches, host journals, external providers,
backups and arbitrary runtime data are not automatically covered. Validate
that no user workspace data persists after strict session retirement and that
standard persistence works after pod replacement. Review pinned images and
runtime compatibility. See [confinement and hardware](managed-gpu.md) and
[acceptance gates](production-readiness.md).

## Where next?

[Find a fix by symptom](troubleshooting.md) or [manage and remove workspaces](operations.md).
