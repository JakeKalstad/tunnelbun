# Controller automation: REST and MCP

In **AI agents & automation**, create a personal access key. Existing Read,
Devices and Network operator keys have unchanged privileges. The new
**Controller-wide read only** and **Controller-wide operator** scopes require
a current administrator, are bound to that administrator's identity version,
and expire in 1–30 days. The selected network is a revocation anchor, not
the access boundary for these two scopes. Deleting the anchor invalidates
the key; an operator cannot delete its own anchor. Independent service keys
remain read-only and network-bound. Prefer the least privileged key.

Use the controller's verified HTTPS hostname and trust its private CA.
Configure MCP Streamable HTTP at `https://tunnelbun.local:8443/mcp` with
the bearer key in a secret manager; no cookie scraping or CSRF automation is
needed. The endpoint is stateless JSON MCP, not an OAuth-discovery server.
Do not expose keys to model prompts or command logs. Some explicit registration
operations return one-time credentials: use them through a trusted tool or local
terminal, not an untrusted model.

The same catalog drives REST tool discovery, OpenAPI and MCP tool discovery.
All arguments are JSON strings, including numbers and boolean values; omitted,
unknown or non-string fields are rejected. Use empty strings for optional form
fields when the tool schema requires them. Destructive operations require exact
resource confirmation and application changes also require the observed UID.
These are not substitutes for a human approval policy in the client.

```sh
export TB_URL=https://tunnelbun.local:8443
export TB_CA=/usr/local/share/tunnelbun/ca.crt
read -rsp 'Tunnelbun key: ' TB_KEY; echo
curl --fail-with-body --cacert "$TB_CA" -H "Authorization: Bearer $TB_KEY" \
  "$TB_URL/api/v1/automation/tools"
curl --fail-with-body --cacert "$TB_CA" -H "Authorization: Bearer $TB_KEY" \
  -H 'Content-Type: application/json' -d '{}' \
  "$TB_URL/api/v1/automation/compute_inventory"
unset TB_KEY
```

OpenAPI: `GET /api/v1/automation/openapi.json`. REST calls:
`POST /api/v1/automation/<tool>`. MCP clients use `tools/list` and
`tools/call` after initialization. The existing metrics endpoint continues to
describe the anchor network. Controller-wide tools must be discovered with
the controller-wide key. Legacy network keys cannot see or call them.

## Controller-wide capabilities

| UI workflow | Tools |
|---|---|
| Overview and network inventory | list_networks, network_devices, network_policy |
| Network lifecycle | create_network, update_network, delete_network |
| Device enrollment and revoke | create_device_invite, remove_network_device; native device join/config endpoints |
| Gateway and network access | configure_gateway, configure_endpoint, set_network_restriction, change_access_rule |
| DNS policy and discovery | replace_network_dns, dns_metrics, network_discovery |
| Compute and Apps | compute_inventory, application_catalogue, register_cluster, revoke_cluster |
| Kubernetes application lifecycle | create_application, scale_application, update_application_image, restart_application, delete_application |
| Private AI lifecycle | stop_ai_workspace, resume_ai_workspace, forget_ai_workspace |
| Managed host/agent lifecycle | execution_inventory, register_execution_host, set_workload_state, revoke_execution_host |
| Identity inventory and onboarding | identity_inventory, list_account_invitations, create_account_invitation, revoke_account_invitation |
| Private app access | publish_application, unpublish_application |
| Audit | controller_audit |

Application mutations use the same queue and validation code as the UI.
A queued receipt is not deployment success: poll compute_inventory to observe
fresh status, pending operation and last result. Connector reports are
authenticated, not proof of physical cluster reachability. Stale or unpaired
connections cannot accept new app operations. Generic application changes are
disabled under controller ZDR. Standard AI resume remains blocked under ZDR.
Registration does not provision a cluster or approve pairing; revocation does
not delete existing Kubernetes resources. Local runtime stop must be verified.

## Deliberate boundaries and remaining parity

Controller-wide scopes are high-authority administrator credentials, not
unattended root accounts. This release does not expose arbitrary shell,
sudo, kubeconfig, secret values, MFA enrollment/recovery, credential issuance
for management keys, signing-key rotation, backups/restores/uninstall or
privileged host preparation through MCP. Keep those actions in their existing
local or interactive flows. User/group and OIDC client mutations and RTC signalling/inbox are not yet first-class controller automation tools. Guided
Private AI planning and launch/recovery remain in the verified local assistant;
do not fake browser approval or run generated commands remotely. The
controller audit tool returns only the bounded recent network audit window;
the durable administrator audit export remains separate.

## Upgrade and verification

Back up before upgrading. Schema 5 expands the automation scope constraint.
Startup under the exclusive installation lock checks the installation ID,
transactionally preserves all existing keys and replaces only the scope
table and schema marker. Older controllers reject version 5; **do not downgrade
against an upgraded database**. Backup verification accepts version 4 and 5
so older snapshots remain restorable through the normal upgrade path.

```sh
make test-tunnelbun-user
make test-tunnelbun-user PROFILE=browser
python3 tests/user_e2e/run.py --only controller-api-mcp
```

The dedicated target needs no Pipkin checkout. The API/MCP journey uses TLS,
real login, key issuance, REST/MCP/UI state continuity, restart and revocation.
The Go fixture suite exercises connector polling, stale UID rejection, scope
isolation, and the version-4 migration in the maintained SQLite driver suite.
The live GPU, real-device networking, PostgreSQL upgrade and external MCP
client release gates must still run on staging infrastructure.
