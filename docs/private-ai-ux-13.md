# Private AI UX 13 — GPU-to-model handoff and checkpoint recovery

The GPU Job can be Complete while its preceding SuccessCriteriaMet condition
is also True. The launcher now parses the structured Job status instead of
matching positional JSONPath text. A failed, terminating, deleted or replaced
Job does not authorize activation. GPU log retrieval is informational, not a
requirement for proceeding. Kubernetes canonical resource quantities (e.g.
8192Mi vs 8Gi) compare by bytes.

## Upgrade and continue

1. Overlay the updated source in the existing management checkout, then run
   `make upgrade` as the normal management user. The upgrade refreshes unchanged,
   already approved connector user services from that checkout if running. It
   does not enable new services or touch custom service units.
2. Open **Private AI → Manage workspaces** and refresh the existing
   workspace. Do not create another connector, GPU cluster, namespace or PVC.
3. If the old deployment launcher has exited, use **Continue deployment in this
   workspace**. Copy and run the command from the updated checkout. New
   launchers are serialized locally; older launchers must be stopped first.
4. Keep the terminal open until Pipkin is ready; use the existing loopback
   link. In ZDR mode, keep the original session terminal open for its guarded
   cleanup.

The continuation uses the original persisted plan, connector identity, context,
API endpoint, CA, pinned image/model revisions, namespace and model PVC. It
checks the live namespace retention label, restricted pod security, original
GPU probe, storage and exact model staging spec. It accepts both unknown and
matching retention mode in a scoped connector status report; the local check
remains authoritative. A pending or completed staging Job is reused without
downloading again or replacing the Job.

New deployments preserve the successful GPU Job until activation, eliminating
the destructive gap between GPU and model staging. A new stage Job records the
original GPU Job UID; both checkpoints fence activation and a removed
checkpoint refuses recovery. Older stage-only deployments can be recovered
only if their existing stage manifest matches the saved plan. Recovery does
not grant the connector create permissions, perform remote shell execution,
expose any new network listener, or transmit administrator kubeconfigs or
workload logs. The existing deny-all, tmpfs, swap and native Pipkin ZDR checks
remain unchanged.

## Regression checks

- Generated-launcher integration: standard fresh launch and ZDR interruption
  after GPU completion followed by recovery in the same namespace. Both
  reached the loopback port-forward step with a fake Kubernetes API, including
  a failed GPU log request and canonical GPU probe memory units.
- Local checkpoint tests: existing download reuse, completed download reuse,
  legacy stage-only continuation, changed manifest, failed/deleting Jobs,
  original GPU UID cancellation fence, unexpected resources and namespace
  cancellation.
- Recovery visibility regression: fresh GPU report with unknown retention
  mode permits local recovery, a mismatched mode and a lifecycle operation
  in progress prohibit it.

## Boundaries

This corrects the actual GPU-to-model transition and supports explicit
continuation of the verified GPU/model staging checkpoint. It is not a
controller-side automatic deployment executor. It deliberately refuses
failed or changed Jobs, unexpected workloads, a cancelled namespace,
ambiguous storage and partially activated/retired ZDR sessions instead of
adopting or deleting them. Standard workspaces that have successfully
activated can use the existing private Open and Resume controls. Live
GPU/CUDA, registry, storage, CNI enforcement, swap/runtime attestation and
actual inference require verification on the management machine.
