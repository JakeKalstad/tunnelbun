# Guided cluster and Private AI onboarding

## Recommended flow

1. Open **Applications → Connect a cluster** (existing Kubernetes) or **Private AI → GPU setup** (new NVIDIA workspace). Register once. The exact connection-specific launch command carries the public connector ID, controller HTTPS origin and setup mode, not a token.
2. Run the command as the normal management user, then open its one-time loopback authorization link. If the NVIDIA host is not yet prepared, use the separately disclosed one-time host preparation command. Browser actions never invoke sudo.
3. Request secure pairing in the local assistant. The verified public controller CA path is prefilled. Open the controller approval link, sign in as an administrator if necessary, and type the eight-character code shown on the local assistant. Return to the assistant and select **Check pairing / request approval**. No bearer needs to be copied.
4. For an existing cluster, review the discovered current context (or choose another detected context) and aggregate GPU reporting. For a GPU workspace, create or recover the verified local profile. Approve the restricted namespace setup and local persistent service.
5. Refresh the controller. Deployment is available only after fresh healthy inventory and the independent Private AI runtime checks. Review immutable model/image inputs before launching. Confirmed settings can be reopened from **Saved deployment settings**.

Terminal-only hosts may explicitly issue a one-time alternative token from the pending connection's advanced settings. It is shown only in the uncached, authenticated response to this action. The old token path remains available for already-issued older registrations. Active credentials cannot be replaced by pairing or alternative token issuance. If an older unsaved registration's token is lost, revoke the unused registration and use a new one without deleting the GPU workspace.

## Privacy and recovery

Pairing requests carry only the candidate credential hash. The raw candidate is generated and retained on the management computer in a private mode-0600 credential file, separate from the job checkpoint; it becomes an active scoped credential only after administrator approval. The controller's approval challenge expires after ten minutes and is consumed by approval. If the controller restarts before approval, request a new challenge from the local assistant using the same candidate. If it restarts after approval, the committed credential hash allows the assistant to recover; the raw credential never travels in a URL, command or progress payload. The alternative legacy token is explicitly requested only for terminal-only workflows.

The local assistant retains selected connection/mode/context/GPU/CA path in private selection metadata and only typed action/status/stage outcomes in its job checkpoint (with a hashed connection binding). A restart marks pending/running jobs interrupted; it does not execute them without another local approval. A bare launch restores the last approved selection. Cancel stops the fixed local worker process group, not already-created resources.

Guided browser setup uses a stable connector-scoped namespace and a private setup receipt tied to the cluster API/CA fingerprint and selected context. It reuses only fixed manifest objects whose ownership marker and required security-sensitive fields match the receipt, never patches or deletes existing objects as part of recovery, and verifies controller authorization before each mutating setup stage. Missing or mismatched receipts and modified objects fail closed for manual investigation. Existing connector configurations resume through their normal scoped service and inventory check.

Controller setup checkpoints and confirmed deployment preferences are operational metadata only, persisted alongside connector/workspace records. Historical setup state does not establish readiness. Revocation clears the setup/plan metadata; forgetting a tracked workspace removes its saved settings, not its workloads. No command output, kubeconfig, application data, prompt, log, Kubernetes credential or model file enters the new metadata tables.

## Validation boundary

For the current GPU-to-model checkpoint continuation, see [Private AI UX 13](private-ai-ux-13.md). The local connector workflow supports restart/retry and cancellation. A recovered GPU context is not evidence that Tunnelbun created the cluster: destructive uninstall still checks the original creation receipt. Saved Private AI model preferences can restore review, but the separate model staging/launch terminal block has not been converted into a fully resumable, cancellable typed worker. It still refuses replacement of existing quick-start deployments. An interrupted completed GPU probe or pending/completed model staging Job can now be explicitly continued from the existing workspace when the local ownership and plan checks pass; failed, changed or partially activated resources still require local inspection rather than automatic replay. Terminal-only legacy bootstrap retains its previous manual recovery path.

Real GPU/CNI/ZDR runtime checks, TLS/browser end-to-end pairing on a management host, PostgreSQL migration testing, and interrupted Kubernetes setup under actual API-server admission/defaulting remain necessary before a production readiness claim.
