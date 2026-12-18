package relational

import (
	"context"
	"time"
)

// These repository operations are transaction composable. Domain authorization
// and validation remain the responsibility of the caller.
type Gateway struct {
	NetworkID, NodeID, Subnet, Subnet6 string
	DNS, Discovery                     bool
}
type AccessRule struct {
	NetworkID, Source, Destination, Protocol string
	Port                                     int
}
type AutomationKey struct {
	TokenHash, ID, Name, Owner, NetworkID, Scope string
	Expires                                      time.Time
	IdentityVersion                              int64
	Service                                      bool
}
type OIDCClient struct {
	ID, Name, RedirectURI, SecretHash string
	Public                            bool
	Version                           int64
}

func (s *Store) PutGateway(ctx context.Context, g Gateway) error {
	return s.exec(ctx, `INSERT INTO network_gateways(network_id,node_id,subnet,subnet6,dns,discovery) VALUES(?,?,?,?,?,?) ON CONFLICT(network_id) DO UPDATE SET node_id=excluded.node_id,subnet=excluded.subnet,subnet6=excluded.subnet6,dns=excluded.dns,discovery=excluded.discovery`, g.NetworkID, g.NodeID, g.Subnet, g.Subnet6, g.DNS, g.Discovery)
}
func (s *Store) SetAccessRestricted(ctx context.Context, network string, restricted bool) error {
	return s.exec(ctx, `INSERT INTO access_policies(network_id,restricted) VALUES(?,?) ON CONFLICT(network_id) DO UPDATE SET restricted=excluded.restricted`, network, restricted)
}
func (s *Store) InsertAccessRule(ctx context.Context, r AccessRule) error {
	return s.exec(ctx, `INSERT INTO access_rules(network_id,source,destination,protocol,port) VALUES(?,?,?,?,?)`, r.NetworkID, r.Source, r.Destination, r.Protocol, r.Port)
}
func (s *Store) ClearAccessRules(ctx context.Context, network string) error {
	return s.exec(ctx, `DELETE FROM access_rules WHERE network_id=?`, network)
}
func (s *Store) InsertDNSRule(ctx context.Context, network, kind, domain string) error {
	return s.exec(ctx, `INSERT INTO dns_rules(network_id,kind,domain) VALUES(?,?,?)`, network, kind, domain)
}
func (s *Store) ClearDNSRules(ctx context.Context, network string) error {
	return s.exec(ctx, `DELETE FROM dns_rules WHERE network_id=?`, network)
}
func (s *Store) InsertAutomationKey(ctx context.Context, k AutomationKey) error {
	return s.exec(ctx, `INSERT INTO automation_keys(token_hash,id,name,owner,network_id,scope,expires,identity_version,service) VALUES(?,?,?,?,?,?,?,?,?)`, k.TokenHash, k.ID, k.Name, k.Owner, k.NetworkID, k.Scope, k.Expires.UTC().Format(time.RFC3339Nano), k.IdentityVersion, k.Service)
}
func (s *Store) DeleteAutomationKey(ctx context.Context, id, network string) error {
	return s.affected(ctx, `DELETE FROM automation_keys WHERE id=? AND network_id=?`, id, network)
}
func (s *Store) InsertGroup(ctx context.Context, name, description string) error {
	return s.exec(ctx, `INSERT INTO groups(name,description) VALUES(?,?)`, name, description)
}
func (s *Store) AddGroupMember(ctx context.Context, user, group string) error {
	return s.exec(ctx, `INSERT INTO group_memberships(user_id,group_name) VALUES(?,?)`, user, group)
}
func (s *Store) RemoveGroupMember(ctx context.Context, user, group string) error {
	return s.affected(ctx, `DELETE FROM group_memberships WHERE user_id=? AND group_name=?`, user, group)
}
func (s *Store) InsertMFA(ctx context.Context, user, secret string, step int64) error {
	return s.exec(ctx, `INSERT INTO mfa_credentials(user_id,secret,last_step) VALUES(?,?,?)`, user, secret, step)
}
func (s *Store) ClearRecoveryCodes(ctx context.Context, user string) error {
	return s.exec(ctx, `DELETE FROM recovery_codes WHERE user_id=?`, user)
}
func (s *Store) SetMFAPolicy(ctx context.Context, required bool) error {
	return s.exec(ctx, `INSERT INTO identity_policy(id,mfa_required) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET mfa_required=excluded.mfa_required`, required)
}
func (s *Store) InsertOIDCClient(ctx context.Context, c OIDCClient) error {
	return s.exec(ctx, `INSERT INTO oidc_clients(id,name,redirect_uri,secret_hash,public,version) VALUES(?,?,?,?,?,?)`, c.ID, c.Name, c.RedirectURI, c.SecretHash, c.Public, c.Version)
}
func (s *Store) RevokeExecutionHost(ctx context.Context, id string) error {
	return s.affected(ctx, `UPDATE execution_hosts SET revoked=true WHERE id=?`, id)
}
func (s *Store) DeleteWorkload(ctx context.Context, w Workload) error {
	return s.affected(ctx, `DELETE FROM execution_workloads WHERE host_id=? AND name=? AND deployment_id=? AND revision=?`, w.HostID, w.Name, w.DeploymentID, w.Revision)
}
