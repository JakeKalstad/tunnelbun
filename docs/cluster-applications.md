# Deploy applications to Kubernetes

The Applications dashboard supports existing Kubernetes clusters, including kind, Minikube and Tunnelbun-created k3d clusters. It is an administrator-only feature. A separate local connector manages one newly created application namespace; the controller never receives an admin kubeconfig or the Kubernetes service-account token.

## 1. Create or connect a cluster

For a fresh local cluster, open **Kubernetes → Create local cluster**, review defaults, and run the generated script in your Linux terminal. Docker, k3d, kubectl and Python 3 must be installed. The script prints a private kubeconfig path, an export command for subsequent kubectl use, and the context to select in the dashboard-generated connector command. Click **Connect to Applications** and register the connector. No VPN is necessary; mesh API access or service publication can be enabled separately.

For an already running kind, Minikube or other Kubernetes cluster:

1. Open **Kubernetes → Applications → Connect a cluster** in Tunnelbun and register a connection.
2. Copy the connection-specific command shown after registration and run it from the Tunnelbun checkout on the trusted Kubernetes management machine. Use your ordinary management account, not sudo. The command selects the connector ID and controller address; it never includes the token.

   Choose a discovered context, accept or change the suggested unused namespace, verify the public CA file and enter the one-time token at the hidden prompt. The default namespace and its companion control namespace are checked before provisioning. If both already exist, a new pair is suggested; existing resources are never adopted automatically.

   Setup requires permission to create namespaces, namespace Roles/RoleBindings, ServiceAccounts, ResourceQuotas and NetworkPolicies, run a dry-run Pod admission check, and request a service-account token. Kubernetes must enforce the restricted Pod Security admission policy. The local Kubernetes API must be directly reachable with verified TLS. Setup does not reuse existing namespaces.

3. Leave the connector running. Refresh Applications until it reports **Connected**. Runtime access is scoped to the new namespace, not cluster administration. The credential ServiceAccount is in a separate namespace so an application cannot mount its credentials.

New configurations are stored as `~/.config/tunnelbun/cluster-<connector-id>.json` (0600). Existing configurations, including `cluster-apps.json`, remain usable. If multiple configurations are present, commands require an unambiguous `--connector-id`, `--context` or `--config`. The dashboard supplies the exact ID. No migration or cluster recreation is required.

Setup requests a 24-hour Kubernetes token; the actual lifetime depends on API-server configuration. Stop the connector, renew proactively and restart using the connection-specific commands in Applications:

```sh
python3 deploy/cluster-apps.py --connector-id CONNECTOR_ID renew
python3 deploy/cluster-apps.py --connector-id CONNECTOR_ID run
```

Run under a trusted local supervisor if continuous management is desired. Automated token rotation and service installation are not included. If bootstrap fails partway through, inspect the new namespaces locally before cleanup or retrying with a new namespace; do not delete a namespace containing data you need.

## 2. Deploy a database or broker

Choose a template, accept the suggested name and image, and deploy. The advanced settings supply recommended CPU, memory, port and storage defaults. Search public Docker Hub repositories and select an explicit version, or enter a tagged or digest-pinned image manually. Searches send only the entered search terms to Docker Hub; no authentication or Secret values are forwarded. An unavailable registry does not prevent choosing a built-in template. Arbitrary images still require the correct container port and non-root UID.

| Application | Default image | TCP port | Required Secret keys |
|---|---|---:|---|
| PostgreSQL | postgres:17 | 5432 | POSTGRES_PASSWORD |
| Redis | redis:7-alpine | 6379 | REDIS_PASSWORD |
| RabbitMQ | rabbitmq:4 | 5672 | RABBITMQ_DEFAULT_USER, RABBITMQ_DEFAULT_PASS |
| MariaDB | mariadb:11.4 | 3306 | MARIADB_ROOT_PASSWORD |
| NATS | nats:2-alpine | 4222 | None; default template is unauthenticated |
| NGINX | nginxinc/nginx-unprivileged:1.28-alpine | 8080 | None |
| Memcached | memcached:1.6-alpine | 11211 | None |

For PostgreSQL, Redis, RabbitMQ and MariaDB, a new connector can generate random credentials directly inside Kubernetes. Choose **Generate secure credentials automatically** for the supported official image; the app card displays the Secret name and a local retrieval command. No password reaches the controller. Generated Secrets are retained on removal, and collisions are refused rather than overwritten.

Older connectors can opt in without recreating the namespace. Stop the connector, run `python3 deploy/cluster-apps.py --connector-id CONNECTOR_ID enable-credentials`, confirm the namespace, and restart it. Replace `CONNECTOR_ID` with the ID displayed in Applications. This grants create-only Secret access in the dedicated namespace; it does not grant get, list, patch or delete permissions. Kubernetes may store credential material; configure encryption at rest separately.

Alternatively choose **Use an existing Secret** and create it locally before deploying. For example, in Bash:

```sh
read -rsp 'PostgreSQL password: ' db_password; printf '\n'
printf '%s' "$db_password" | kubectl --context kind-ingest-dev -n tb-apps \
  create secret generic postgres-credentials --from-file=POSTGRES_PASSWORD=/dev/stdin
unset db_password
```

Change the context and namespace to your own. Use a securely chosen password. Enter only the Secret name in Tunnelbun. Other templates use their listed keys; create multi-key Secrets from private files and remove temporary copies securely. Do not paste values into the command, argument or non-secret environment fields. Optional environment keys can be included in that app's dedicated Secret. Redis uses its password in the container process arguments; restrict local workload inspection accordingly.

Persistent templates need a functioning default StorageClass (check with `kubectl get storageclass`) and compatible non-root images/volume permissions. Stateless workloads may use up to eight replicas; persistent ones use one replica with a Recreate deployment strategy. Review publishers and pin an image digest for reproducible deployments. Template images and GPU support must be verified against your local cluster; no live image pulls were tested for this release.

## 3. Deploy your own application

Select **Custom container**. Supply a tagged or digest-pinned image, one TCP listening port, replicas, CPU/memory limits, and the numeric non-root UID expected by the image. Optional fields include an existing Secret, non-secret environment values, command/argument JSON arrays, volume storage mounted at /data and NVIDIA GPU requests. The cluster must have the NVIDIA device plugin installed for GPUs.

Your container must run non-root without extra capabilities, host networking, privileged mode or host mounts. It must listen on the selected TCP port. For private images, configure namespace image-pull credentials through your cluster administration process; the dashboard does not configure them.

## 4. Connect to a service

### Publish to enrolled mesh devices

The connector can publish a ready application on its enrolled WireGuard host, with an explicit allowlist of source devices. Existing connectors and namespaces do not need to be recreated. This is an opt-in Linux feature.

1. On the Linux management machine, verify that it is enrolled in the desired Tunnelbun network and its WireGuard interface is up. The Kubernetes API must be reachable from this machine.
2. In **Applications**, select the connector and expand **Private mesh access → Show enrolled hosts and addresses**. Note the management machine’s device ID and overlay IPv4 address. Stop the running connector.
3. As your existing normal Kubernetes management user, run:

   ```sh
   python3 deploy/cluster-apps.py --connector-id CONNECTOR_ID enable-mesh
   python3 deploy/cluster-apps.py --connector-id CONNECTOR_ID run
   ```

   Enter the device ID, IPv4 address and actual WireGuard interface (for example, `bun0`). Confirm the existing application namespace. The command installs a separate namespace Role and RoleBinding granting the connector Pod read and port-forward access. It does not change the existing namespace, Service, workload, or PVC. If using a non-default config, add `--config PATH` before the action.
4. Refresh the application dashboard. For a ready application, open **Publish to private mesh devices**, choose a TCP listening port (1024–65535), tick the enrolled devices which should access it, and publish. For networks with restricted access policies, also grant the selected sources access to the chosen host and TCP port using **Network access**. No other devices are automatically granted access.
5. Wait for **Private listener ready**. From an approved enrolled client, connect with your normal application client to the displayed overlay address and port. The service still has only a ClusterIP within Kubernetes; the private listener is on the management host.
6. To use the DNS name as well, enable the network gateway’s DNS in Tunnelbun, upgrade its agent, and apply the DNS setup guide. After publishing, wait for the refresh timer or run on the gateway:

   ```sh
   sudo systemctl start tunnelbun-dns-refresh.service
   ```

   For example, a PostgreSQL application named `postgres` in namespace `tb-apps` exposed on port 15432 is available at `postgres.tb-apps.apps.home.arpa:15432` on that network. Test with your PostgreSQL client using its own credentials. Use the overlay IP if DNS is not configured.

**Verify access:** test a real application protocol from an approved device, then from an unapproved device on the same mesh and a non-mesh machine. The proxy closes unapproved TCP sessions before relaying any bytes; a TCP SYN or port scan alone is not an authorization test. Remove the publication and verify an already-open session closes, then confirm the Kubernetes service remains operational.

**Remove private access** on the application card to revoke the lease. To change its port or device list, remove and republish. A revoked device or removed network grant is excluded at the next connector poll. A publication stops forwarding when its last valid lease expires (20 seconds from the start of the last successful poll, with bounded socket teardown). Application health, identity, local interface and endpoint are rechecked. After controller restart, publications are deliberately forgotten; recreate them from the dashboard. Deleting or scaling an app to zero removes its publication.

To remove the local capability entirely, stop the connector, run `python3 deploy/cluster-apps.py --connector-id CONNECTOR_ID disable-mesh`, and restart it. This removes the additional port-forward Role and RoleBinding. No Kubernetes application data is removed.

### Private access boundaries

- One IPv4 TCP endpoint per published application, up to eight per connector. The host binds to the specified WireGuard device and exact overlay address. A conflicting port, missing interface or unsupported socket binding fails closed. Do not run the connector as root to work around a failed bind.
- WireGuard authenticates peer traffic; the connector checks the source overlay IP against the explicit device grants. Trust the mesh gateway and enrolled host (including their administrators). This does not establish application-level user identity or TLS. Use the database/API’s own authentication and TLS where appropriate.
- Kubernetes port forwarding targets a selected pod, not a load-balancing proxy. The connector restarts a failed forwarding process when a renewed lease and ready app are available. Existing TCP sessions are not preserved through pod replacement. The connector uses its scoped token via an anonymous memory file; no admin kubeconfig is used by the forwarding process. Local administrators can still inspect their host.
- Port-forward permissions can bypass Kubernetes NetworkPolicy restrictions. The additional namespace Role is optional and grants access to ports of pods in that dedicated namespace, not just one selected app. The dashboard only issues validated app-specific leases, but a compromised connector or local credential has the broader namespace authority. Use a separate namespace for different trust domains.
- Application DNS records are scoped to the selected network’s gateway and only advertised when a listener is recently acknowledged. DNS is not authorization and names may remain cached until refresh/TTL. There is no public DNS, UDP, IPv6 listener, HTTP ingress or automatic TLS certificate issuance. In-cluster application-to-application policy is unchanged.
- Strict controller ZDR mode does not issue leases for these generic workloads. Neither the workload nor the forwarding process is certified ZDR. Application data, request logs, Kubernetes audit and host memory remain subject to their respective retention settings.

### Local and manual SSH access

The dashboard creates a ClusterIP Service; another application in the namespace can use `tb-postgres:5432` (adjust the service name).

For a local client, run the dashboard-generated port-forward command on your management machine:

```sh
kubectl --context kind-ingest-dev -n tb-apps port-forward service/tb-postgres 5432:5432
```

Connect to 127.0.0.1:5432. For another enrolled device, leave the above running and use authorised SSH access over the Tunnelbun network:

```sh
ssh -N -L 5432:127.0.0.1:5432 USER@MESH_IP
```

Connect to 127.0.0.1:5432 on that device. Substitute the management host's user and actual mesh IP. Adjust the local port if already in use. Neither step exposes the service on a public interface. The managed private publication workflow above replaces manual SSH for explicitly authorised devices. Public ingress and per-user application identity policies are not provided.

## 5. Manage applications

Refresh to see the cluster-reported desired and ready replica counts. Scale to zero to stop, scale back up to resume, restart the Deployment, change its image, or remove it. Deletion removes Service and Deployment but preserves any PVC and Secret. Re-creating an app with retained PVCs is intentionally refused until local inspection and resolution. Kubernetes accepts changes before pods become ready, so an accepted operation does not imply a successful rollout.

Use the generated kubectl get/logs commands for local diagnostics. Connection details display the reported context, endpoint, last successful inventory, and token expiry hint. Stop and renew the connector if the API rejects its credentials. Run `python3 deploy/cluster-apps.py --connector-id CONNECTOR_ID doctor` for a read-only inventory check, with the matching `--config PATH` if needed. Inspect events and pending PVCs locally if readiness fails. The controller does not collect container logs or application traffic. If an operation fails partway through, inspect the actual resources before retrying. The connector uses dry-run validation, ownership checks and UID/resource-version preconditions, but Kubernetes is not a multi-object transaction.

Connector registration and action audit metadata persist in the existing Tunnelbun database; inventory, mesh publications and pending commands are memory-only, expire, and are not replayed after controller restart or ambiguous delivery. Running workloads remain in Kubernetes and are rediscovered by the connector. This is not a desired-state reconciler, rollout history, backup or rollback system.

## Security and retention

- Only Tunnelbun administrators can deploy or manage applications. This grants them substantial authority over code and data in the dedicated namespace; it is not a sandbox for mutually untrusted administrators or workloads.
- Restricted Pod Security, bounded namespace quotas, and same-namespace ingress policy are applied at bootstrap. NetworkPolicy enforcement depends on the installed CNI. Egress is not denied. Verify isolation on your cluster.
- The connector uses HTTPS with verified CA bundles and a namespace-scoped token. Its optional mesh Role also allows Pod read and port-forward in the application namespace. The credential role permits creating, but not reading or modifying, Secrets through its API role, but deploying code that references Secrets can grant workloads access to them. Keep only application-specific Secrets in the dedicated namespace. Kubernetes itself stores workload definitions and Secrets; configure its encryption and access policy separately.
- Generic workloads are standard-retention. Controller strict ZDR mode blocks generic application mutations; it does not terminate existing applications or erase their data. Use the dedicated strict AI workflow for that purpose.
- Revoking the connector stops new management actions, not running workloads or already delivered actions. Revoke its local access separately by removing the connector RoleBinding and ServiceAccount after review. Existing Kubernetes resources and data remain.
