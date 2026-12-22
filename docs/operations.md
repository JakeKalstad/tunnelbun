# Operations, repair and removal

[Handbook](README.md) · [Database recovery](dual-database.md) · [Acceptance](user-acceptance.md)

> **Before you start:** use the host that owns the affected resource and make a verified backup before destructive changes. Done when the intended resource is healthy or removed and unrelated resources are unchanged.

Open **Administration → Operations** for service health, capacity, audit and
runbooks. It presents controller observations and reviewed local commands,
not an administrator shell.

![Operations workspace](assets/screenshots/operations.png)

## Routine checks and upgrades

From the trusted source checkout:

```sh
make status
make doctor VERBOSE=1
sudo journalctl -u tunnelbun -n 50 --no-pager
sudo journalctl -u tunnelbunctl -n 50 --no-pager
sudo wg show
```

Make an encrypted backup and check its restoration before changing a
supported installation. Run `make upgrade` to rebuild/update services and
refresh local connector services. Expect brief downtime. Older incompatible
storage is refused; do not uninstall or downgrade to repair registration.
Review both versions and saved identity/state. For backup and PostgreSQL
see [database recovery](dual-database.md).

| Problem | Next action |
|---|---|
| TLS / login | Verify hostname and public CA, inspect controller logs; recover password/MFA through the documented offline path. |
| Device has no handshake | Verify endpoint reachability, UDP/firewall, actual VPN peer state and membership. |
| DNS unavailable | Run `make dns-repair` on the gateway, inspect DNS refresh logs. |
| Stale cluster registration | Open Local connection settings; use the original context/CA and renew or repair. |
| AI deployment stuck | Continue or inspect actual workload stage using [Private AI](v1-ai-quickstart.md#troubleshoot-without-rebuilding-the-cluster). |
| Permission/revoke pending | Verify runtime policy/agent state; do not assume the UI reflects actual termination. |

## Remove a single resource

Use the resource's action and confirmation first. Revocation and stopping
are deliberately different from deleting data. Stop active launchers,
connectors and forwards before permanent removal. Preserve needed standard
workspace files and backups; never export strict session data contrary to
your retention policy.

| Resource | Removal |
|---|---|
| Device | Revoke in My devices/All devices, remove local VPN configuration. |
| Network | Revoke active devices, remove dependent grants, confirm exact network ID. |
| Application | Use the lifecycle action; review separately retained PVCs and Secrets. |
| AI workspace | Stop/retire, then use its exact permanent deletion command. |
| Cluster connector | Revoke and stop its local service; inspect scoped resources. Does not delete the physical cluster. |
| Managed agent | Stop/destroy locally, revoke separate device and API keys; handle deliberately retained data. |
| Automation key | Revoke in AI assistants & automation and test denied calls. |

## Remove a local GPU workspace

**Destructive:** this deletes workloads and storage in the explicitly selected
local Minikube profile; the controller is retained. Export needed standard
workspace content first. Close the local setup assistant and original
launch/forward terminals, stop dependent workloads and connectors, then
from the current checkout:

```sh
make reset-kubernetes PROFILE=tunnelbun-gpu
```

Read the prompt and type `RESET` only for the intended profile. If setup is
still active, close it normally and retry; do not delete the lock file. The
reset uses Docker/profile ownership checks and does not need a working
default kubectl context. If ownership is uncertain or Docker is unreachable,
it stops rather than removing unrelated clusters. Inspect the exact profile
and receipt; explicitly selected local profile reset is distinct from
automatic cleanup. Do not run `docker system prune`, wipe `~/.kube` or delete
all Minikube/k3d profiles.

Read-only checks for the normal dedicated profile:

```sh
minikube profile list
docker ps -a --filter name=tunnelbun-gpu
ls -l "$HOME/.kube/tunnelbun-tunnelbun-gpu.config" \
      "$HOME/.kube/tunnelbun-tunnelbun-gpu.owned"
```

The dedicated config is not the default Kubernetes config. A missing API
and stale config can be repaired or removed only through verified absence/
ownership checks. Do not remove cert files or receipts to force adoption.

## Full uninstall

**Destructive:** intended for decommissioning or disposable development reset.
It deletes the standard installed controller/agent state and credentials;
make encrypted backups and export needed standard application files first.

1. Stop or retire local managed/interactive VPN workloads explicitly; remove their namespaces through their runtime commands.
2. Close the setup assistant, provisioning launchers and local forwards. Stop or remove owned deployments and connectors. Handle external namespaces separately.
3. Run the non-destructive audit, review what it identifies, then uninstall:

```sh
make uninstall-audit
make uninstall
```

Type `RESET` only after confirming the scope. Run `make uninstall-audit`
again to check remaining owned artifacts.

The uninstaller removes standard owned services, state, configuration,
networking, local connector services, safely identified forwards and
verified owned dedicated GPU profiles. Confirmed orphaned dedicated
configuration can be removed even when Kubernetes is gone. It does **not**
delete unrelated external/k3d/legacy clusters, custom paths, shared packages
or unknown processes. A recovered profile without trustworthy ownership is
preserved unless explicitly selected for reset. Browser/mobile CA trust,
separate backups, external databases and retained workload data may require
independent cleanup. Review audit output and handle these intentionally;
there is no blanket removal of everything on the host.

If cleanup refuses because setup is active, permissions cannot be verified,
or ownership is ambiguous, resolve that specific condition and retry. A
refusal protects existing resources; it is not a reason to bypass the
ownership guard.

## Where next?

[Run acceptance](user-acceptance.md) or [choose an error](troubleshooting.md).
