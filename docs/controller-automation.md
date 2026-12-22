# REST API and MCP

[Handbook](README.md) · [Agents](automation.md) · [Acceptance tests](user-acceptance.md)

> **Before you start:** a reachable verified HTTPS controller, a least-privileged key and a trusted client. Done when discovery, an authorized call and a denied call using an insufficient/revoked key behave as expected.

Custom tools and MCP agents use the same authorized operation catalogue.
Build against discovery/OpenAPI rather than scraping HTML, and do not
automate the browser's privileged local setup assistant.

## 1. Issue a scoped key

Open **AI assistants & automation → Create access key**. Select scope,
network and expiration (1–30 days). Copy the once-displayed secret into a
trusted secret manager. Keys are hashed at rest, individually revocable and
rate-limited (120 requests/minute per key, 16 concurrent operations).
Human-owned keys are tied to the issuing account version and current access.

![Scoped API access key setup](assets/screenshots/automation.png)

| Scope | Boundary |
|---|---|
| Read | Selected network: status, devices, clusters, DNS |
| Devices | Read + own static device enrollment/revoke |
| Network operator | Admin-only: selected network operations including DNS policy |
| Independent service identity | Network-bound read only, separately revocable |
| Controller-wide read only | Admin-only: cross-network inventory/discovery |
| Controller-wide operator | Admin-only: controller inventory and permitted operational mutations |

Controller-wide keys have a selected revocation-anchor network, not a
network scope; deleting that network invalidates its keys. Prefer read-only
and network-bound keys. Non-admin personal keys see only their permitted own
device/cluster inventory. Key issuance, local administrator authentication and
MFA are intentionally not tools.

## 2. Discover and call REST

Use the canonical verified HTTPS controller origin and the trusted public CA.
The following uses Bash; replace the hostname. Do not share terminal traces.
Disable shell tracing before reading a secret.

```bash
set +x
export TB_URL='https://controller.local:8443'
export TB_CA='/usr/local/share/tunnelbun/ca.crt'
read -rsp 'Tunnelbun key: ' TB_KEY; echo
curl --fail-with-body --cacert "$TB_CA" \
  -H "Authorization: Bearer $TB_KEY" \
  "$TB_URL/api/v1/automation/tools"
```

Read the tool schema for the selected key; no unauthorized tools should be
discoverable. A controller-wide read key can use:

```bash
curl --fail-with-body --cacert "$TB_CA" \
  -H "Authorization: Bearer $TB_KEY" -H 'Content-Type: application/json' \
  -d '{}' "$TB_URL/api/v1/automation/compute_inventory"
```

With an ordinary read key use `network_status` instead. The OpenAPI description
is `GET /api/v1/automation/openapi.json`; metrics are
`GET /api/v1/automation/metrics` (network anchor metrics).
Every call requires authorization. REST POST calls use a JSON object. Tool
arguments are strings, even numbers and booleans; use the discovered
required/optional fields and exact confirmation values. Unknown/non-string
arguments are rejected. Application changes require the observed UID.

Run `unset TB_KEY` once finished. In production integrations prefer an HTTP
client using a secret manager instead of command arguments that can be visible
in a process listing.

## 3. Connect an MCP client

Use transport **Streamable HTTP**, URL
`https://controller.local:8443/mcp`, and header
`Authorization: Bearer <key>`. Trust the public CA in the actual client;
do not disable TLS. The endpoint implements a stateless JSON subset, not
SSE, OAuth discovery or a stdio transport. Supported negotiation includes
2025-11-25, 2025-06-18 and 2025-03-26 common requests.

For a Bash smoke test with the URL, CA and secret set as above:

```bash
mcp() {
  curl --fail-with-body --cacert "$TB_CA" \
    -H "Authorization: Bearer $TB_KEY" \
    -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    -H 'MCP-Protocol-Version: 2025-11-25' \
    -d "$1" "$TB_URL/mcp"
}
mcp '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"tunnelbun-smoke","version":"1"}}}'
mcp '{"jsonrpc":"2.0","method":"notifications/initialized"}'
mcp '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
mcp '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"compute_inventory","arguments":{}}}'
unset TB_KEY
unset -f mcp
```

The final call assumes controller-wide read authority; replace it with a
tool from actual discovery for other scopes. Tool results contain JSON
encoded text and an `isError` indicator. Handle transport errors and tool
errors separately.

## Controller-wide workflow coverage

| UX area | Tools |
|---|---|
| Inventory | `list_networks`, `network_devices`, `network_policy` |
| Networks | `create_network`, `update_network`, `delete_network` |
| Device enrollment/revoke | `create_device_invite`, `remove_network_device` (native join/config separate) |
| Gateway and ACL | `configure_gateway`, `configure_endpoint`, `set_network_restriction`, `change_access_rule` |
| DNS/discovery | `replace_network_dns`, `dns_metrics`, `network_discovery` |
| Compute and catalogue | `compute_inventory`, `application_catalogue`, `register_cluster`, `revoke_cluster` |
| Application lifecycle | `create_application`, `scale_application`, `update_application_image`, `restart_application`, `delete_application` |
| Private AI lifecycle | `stop_ai_workspace`, `resume_ai_workspace`, `forget_ai_workspace` |
| Agents | `execution_inventory`, `register_execution_host`, `set_workload_state`, `revoke_execution_host` |
| Identity/onboarding | `identity_inventory`, `list_account_invitations`, `create_account_invitation`, `revoke_account_invitation` |
| Private publication | `publish_application`, `unpublish_application` |
| Audit | `controller_audit` (bounded recent window) |

Discover with an actual key to determine which tools it can call. Application
writes use the same validated queue as the UI. Poll inventory for fresh
observations and operation outcomes; a receipt is not success. Registration
does not provision a cluster or approve pairing. Revocation does not
delete the remote cluster. Strict controller ZDR blocks generic changes and
standard-mode resume. Audit attempts and outcomes omit secrets and arguments;
unavailable audit writes block new tool execution. A later outcome-write
failure does not roll back an already committed mutation.

## Boundaries and production use

There is no arbitrary shell, sudo, Docker socket, admin kubeconfig, secret
retrieval, MFA lifecycle, backups/restores/uninstall, signing key rotation,
or privileged preparation in MCP. User/group and OIDC client mutations,
RTC/inbox, and the full guided Private AI launch/recovery remain separate
interactive/local flows. There is no automatic OAuth approval or full MCP
conformance claim. Confirmation strings are not independent human approval.

Use read-only discovery first. Give mutation keys only to trusted clients,
require independent approval for destructive actions, validate observed
identities and poll for fresh status. Revoke keys and verify denial when
the integration is retired. Use Activity log/audit export for durable
administrator investigation. Test with a real controller:

```sh
make test-tunnelbun-user
python3 tests/user_e2e/run.py --product tunnelbun --only controller-api-mcp
```

See [acceptance](user-acceptance.md) for reports and external-client gates.

## Where next?

[Run end-to-end REST/MCP tests](user-acceptance.md).
