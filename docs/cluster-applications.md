# Compute & Apps

[Handbook](README.md) · [Private AI](v1-ai-quickstart.md) · [Operations](operations.md)

> **Before you start:** use your normal Kubernetes management user on the host with the intended kubeconfig. Done when the connector reports fresh inventory and the application responds from an allowed client.

**Compute & Apps** is the shared navigation for Kubernetes and workloads.
A device is a WireGuard identity, a physical cluster is a Kubernetes
installation, and a connector is a scoped registration into that cluster.
Multiple connectors may point to a single cluster; fresh matching cluster
UIDs allow inventory grouping, while stale or unverified registrations are
kept separate. Connectors are not cluster-admin credentials.

![Kubernetes inventory and private AI entry point](assets/screenshots/compute.png)

## Create or connect Kubernetes

**Existing cluster:** use a trusted Linux management computer with a verified
local kubeconfig, compatible kubectl and Python. Open **Kubernetes clusters**
or **Applications → Connect a cluster**. Register the connection.

**New CPU development cluster:** from **Kubernetes clusters**, choose the
local creation workflow (Docker Engine 28+, k3d v5, kubectl). The generated
command verifies ranges and creates a single-host cluster with a loopback
API; mesh access is a separate explicit option for enrolled hosts. Review and
run it as the normal Docker-enabled user. The cluster is not HA.

**GPU cluster:** use [Private AI](v1-ai-quickstart.md) and its dedicated
Minikube flow. Do not replace another cluster to obtain a GPU.

### Secure pairing and local connector

Run the connection-specific command shown by the dashboard from the current
source on the Kubernetes management computer. It uses the known connection
ID and canonical controller HTTPS origin.

1. Open the one-use loopback authorization URL printed in the terminal within ten minutes.
2. In the local assistant, choose the detected Kubernetes context (or dedicated GPU workspace), verify the controller public CA, request pairing and approve the matching code on the controller. Older registrations may need their original token.
3. Approve the scoped control/application namespace and permissions, then connect.
4. Check the controller's live setup state. A persistent systemd **user** connector should report inventory; keep the checkout in place.

The local assistant intentionally uses `http://127.0.0.1:8765`, not the
controller mDNS name. It remains local to the management host; the controller's
requests use verified HTTPS. The session expires after four hours. Lock it or
close the terminal when finished; the connector service remains independent.
The user service manager must run (boot-before-login needs separately
approved lingering). The controller never receives an admin kubeconfig or
Docker socket.

If setup was interrupted, reopen **Local connection settings** and use
the original registration, context and verified CA. Repair/renew rather
than registering duplicates. A replaced/unrelated cluster is not adopted.
The connector's local admin endpoint and TLS identity must match.

## Deploy an application

Open **App catalogue**, choose the preset and destination connection.

![The built-in catalogue](assets/screenshots/catalogue.png)

PostgreSQL, Redis, RabbitMQ, MariaDB, Memcached, NGINX, NATS and custom
containers use the scoped namespace. Select explicit image versions/digests,
review resource/storage settings, and use an existing Secret or the permitted
create-only generated-credentials flow. Never paste passwords or API keys into
ordinary environment fields. If generated credentials are unavailable,
upgrade/renew the connector and enable the specific permission in its local
settings. Generic applications are standard retention; controller strict ZDR
blocks their mutations and managed publications.

Use **Applications** to monitor readiness, scale, restart, change the image,
stop or remove. Persistent workloads require compatible storage and
stateful replica restrictions. A queued request or inventory status is not
proof that the service is healthy.

![Applications inventory](assets/screenshots/applications.png)

## Open or publish a service

Applications begin as private ClusterIP services. Use the **Open** or copyable
local access command where offered (run on the management computer, using the
verified context). Local forwarding must bind loopback. A remote computer's
localhost is not the management computer's localhost.

For selected enrolled mesh devices, enable mesh publication on the enrolled
Linux connector host, using the local connection workflow; then select the
application port and permitted devices under Applications. Use the published
mesh address or configured application DNS name, not a public NodePort.
Leases expire when the controller stops confirming them and are cleared on
controller restart. This grants network reachability, not application login.

For manual recovery of an existing mesh-enabled connector, stop its service
first and use its actual registration ID:

```sh
python3 deploy/cluster-apps.py --connector-id CONNECTOR_ID enable-mesh
python3 deploy/cluster-apps.py --connector-id CONNECTOR_ID run
```

Prefer the UI-generated commands because they select the correct identities.
Test access from an authorized client and denial from an unapproved one.

## Remove or disconnect

- **Remove application:** removes the selected owned application; PVCs and Secrets are deliberately retained. Review and delete them separately when no longer required.
- **Private AI workspace:** use its lifecycle page and explicit permanent namespace deletion command; see [Private AI](v1-ai-quickstart.md).
- **Revoke/disconnect connector:** invalidates controller access; it does not erase the remote namespace or cluster. Stop the corresponding local user service and clean its named resources through the local removal flow.
- **Delete a dedicated local GPU cluster:** use the [reset instructions](operations.md#remove-a-local-gpu-workspace), never blanket Docker/Kubernetes deletion.

Inspect any pending operations and verify actual cluster state after removal.
Do not destroy an unrelated cluster simply because its name or endpoint looks
familiar.

## Where next?

[Deploy Private AI](v1-ai-quickstart.md), or [repair your existing connection](troubleshooting.md#pairing-unavailable-or-missing-connector).
