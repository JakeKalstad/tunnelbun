# UX checkpoint — connection and onboarding consistency

For the current guided local assistant, authenticated setup progress and retry behavior, see [Guided cluster and Private AI onboarding](ux-provisioning-unification.md). This page describes the previous checkpoint.

## Using the updated workflows

- Start from **Guided setup** and select the task. Private AI and local Kubernetes do not require a new VPN network.
- Use **Compute & applications** for Kubernetes, application management, Private AI and agents.
- For a new GPU development cluster, choose **Kubernetes → GPU setup → Register and prepare GPU cluster**. Register once and run the generated command as the local management user.
- For an existing cluster, register once in **Applications** or **Private AI**. Run the generated connector-specific command. Select the discovered context, review the suggested unused namespace, verify the controller CA and enter the token at the hidden prompt.
- For a newly generated k3d cluster, export the private kubeconfig printed by its script before running the dashboard command.
- Refresh connection status and select the connected cluster. Use the exact diagnostic and restart commands in connection details.

New local configurations are keyed by the connector ID; old configurations remain usable when their ID matches. With multiple local configurations, an unqualified command fails rather than silently choosing a cluster. An explicit custom configuration may still be selected by path.

No VPN network, Kubernetes cluster or namespace is created simply by viewing the pages. Existing namespaces are never automatically adopted or deleted. GPU provisioning requires explicit local consent, and strict Private AI preflight is unchanged.

## Remaining work

A privileged, narrowly scoped local provisioning helper is still needed for a fully browser-driven workflow and resumable stages, including interruption recovery and owned-resource cleanup of external Kubernetes namespaces. The connector still needs a foreground process or a trusted local supervisor. Existing profiles with incomplete or missing kubeconfigs require local inspection; they are never automatically recreated. Do not treat the development GPU readiness check as proof of ZDR compliance.
