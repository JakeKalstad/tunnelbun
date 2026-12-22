# Get unstuck

[Handbook](README.md) · [Operations](operations.md)

Most problems are a missing prerequisite, a stale connection or a wrong context — not a reason to reinstall. Start with the symptom you see. Check the exact resource that failed, keep existing workspaces intact, and use the smallest repair that makes sense.

## I can't open the controller or sign in

| What you see | Try this |
|---|---|
| Certificate warning / unknown certificate | [Verify and trust the public CA](getting-started.md#2-trust-the-controller). Open the exact printed HTTPS origin, not an IP substituted for the hostname. |
| .local address unreachable | [Check local discovery and remote reachability](networking.md#connect-a-phone-or-computer). mDNS works on its local link; LTE needs a reachable stable origin. |
| Forgot password or MFA | Use the [offline account recovery](identity-security.md#revoke-identity-or-recover-access) procedure. Do not uninstall. |

## Pairing unavailable or missing connector

You may see “Pairing unavailable” or “This registration has no saved connector.” On the Kubernetes management computer, reopen the connection-specific local helper from the original registration. Check the canonical controller HTTPS origin, verified CA, and pending pairing approval. Older registrations may require the original token. If the older connector is paired, use Local connection settings and Renew or Repair; do not create another registration merely because the current one is stale.

[Secure pairing instructions](cluster-applications.md#secure-pairing-and-local-connector).

## GPU prerequisite not ready or local verification failed

You may see “Graphics support or a GPU prerequisite is not ready”, “The selected GPU workspace did not pass its local verification” or “The local workspace API could not be verified or repaired safely.” Use the dedicated GPU profile and its private kubeconfig, not the current default kubectl context. Run initial GPU host preparation only if required. Check the real GPU driver, Docker GPU access and cluster API; use GPU setup's **Repair workspace connection**. Initial creation never needs to overwrite another cluster.

[GPU setup and diagnostic commands](v1-ai-quickstart.md#troubleshoot-without-rebuilding-the-cluster).

## Cannot locate context or localhost:8080

Check which configuration your command actually reads. For the default dedicated GPU workspace, use the supplied exact kubeconfig and context. If the cluster has disappeared, inspect the profile and Docker container before attempting repair. Never disable TLS validation to make a stale endpoint work.

[Private AI checks](v1-ai-quickstart.md#troubleshoot-without-rebuilding-the-cluster) · [Reset a local workspace](operations.md#remove-a-local-gpu-workspace).

## GPU check changed, insufficient GPU memory or model rollout failed

If the message says “GPU check changed”, “GPU check passed. Waiting for the launcher to start model download”, or “deployment exceeded its progress deadline”, check the saved deployment stage first. The GPU probe must describe the current hardware, namespace and pin. A completed GPU Job isn't a running model. Choose a model and context length that fit the actual GPU. Open Manage workspaces and use Continue for the original workspace where offered; it revalidates checkpoints. Inspect its actual model container state/events for rollout failure without publishing sensitive payloads.

[Continue and repair](v1-ai-quickstart.md#5-continue-repair-or-remove).

## Pipkin unavailable, cross origin or port 8787 already in use

First ensure both workload containers are ready, then open the exact loopback address printed by the forward on the management computer. Don't mix IPs, hostnames or ports. Close the older verified local forward if it conflicts; use the workspace's copyable Open command. If your workspace is empty, use Pipkin's import controls rather than mounting your entire home folder. A ready pod is not proof of inference; test a non-sensitive prompt before use.

[Use Pipkin](v1-ai-quickstart.md#4-use-pipkin).

## DNS, handshake or remote access isn't working

If there is no handshake, check the client endpoint and gateway's UDP reachability before diagnosing DNS. If the handshake works, check authorized routes and the gateway resolver. On the intended gateway, run `make dns-repair` for resolver recovery. Use Network access to verify the current grant and policy report; revocation is not proved until actual traffic is denied.

[Networking and remote access](networking.md).

## Reset or uninstall is blocked

If the initial setup is incomplete or its owned-resource check failed, inspect the original registration and context before changing anything. Close the provisioning assistant normally and stop the original launchers, owned forwards and agents. Read the exact refusal; protected or unverified resources must not be deleted blindly. Use the non-destructive uninstall audit and the selected-profile reset instead of clearing all Docker or Kubernetes state.

[Owned-resource removal](operations.md#full-uninstall).

## Still need help?

Collect the smallest useful evidence from the affected host:

```sh
make status
make doctor VERBOSE=1
sudo journalctl -u tunnelbun -n 50 --no-pager
```

Include the failing stage, action, source version and sanitized log excerpt. If a fixture test failed, run the acceptance suite and share its reviewed report bundle. Remove tokens, private keys, prompts and workspace content before sharing diagnostics.

[Acceptance tests and reports](user-acceptance.md#read-the-report).
