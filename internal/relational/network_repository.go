package relational

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"time"

	"tunnelbun/internal/core"
)

// NetworkRepository stores durable network configuration; observations are
// deliberately omitted. One controller owns the domain state and serializes writes.
type NetworkRepository struct {
	db              *sql.DB
	dialect         Dialect
	owner           string
	onUnknownCommit func(error)
}

var _ core.StateRepository[core.Data] = (*NetworkRepository)(nil)

func NewNetworkRepository(db *sql.DB, dialect Dialect) (*NetworkRepository, error) {
	if db == nil || (dialect != SQLite && dialect != Postgres) {
		return nil, errors.New("invalid network database")
	}
	return &NetworkRepository{db: db, dialect: dialect}, nil
}
func networkRows(d core.Data) []rowSet {
	networks := table("networks", "id name description prefix prefix6 position", 1)
	retired := table("retired_networks", "id", 1)
	nodes := table("devices", "id network_id name public_key endpoint ip ip6 token_hash owner created revoked static", 1)
	tombstones := table("retired_devices", "id network_id name public_key endpoint ip owner created static", 1)
	gateways := table("network_gateways", "network_id node_id subnet subnet6 dns discovery", 1)
	invites := table("network_invites", "token_hash network_id owner expires", 1)
	dns := table("dns_policies", "network_id", 1)
	dnsRules := table("dns_rules", "network_id kind domain position", 3)
	access := table("access_policies", "network_id restricted", 1)
	rules := table("access_rules", "network_id source destination protocol port position", 5)
	keys := table("automation_keys", "token_hash id name owner network_id scope expires identity_version service", 1)
	hosts := table("execution_hosts", "id name token_hash revoked", 1)
	watches := table("ai_workspace_watches", "host_id namespace", 2)
	setups := table("cluster_setup_jobs", "host_id phase status updated_at", 1)
	plans := table("ai_launch_plans", "host_id namespace plan_json", 2)
	workloads := table("execution_workloads", "host_id name deployment_id runtime desired_state revision", 2)
	prefixes := map[string]string{}
	for i, n := range d.Networks {
		networks.add(n.ID, n.Name, n.Description, n.Prefix, n.Prefix6, i)
		prefixes[n.ID] = n.Prefix6
	}
	for id, v := range d.RetiredNetworks {
		if v {
			retired.add(id)
		}
	}
	for _, n := range d.Nodes {
		if d.RetiredNetworks[n.Network] {
			tombstones.add(n.ID, n.Network, n.Name, n.PublicKey, n.Endpoint, n.IP, n.Owner, date(n.Created), n.Static)
			continue
		}
		nodes.add(n.ID, n.Network, n.Name, n.PublicKey, n.Endpoint, n.IP, core.OverlayIPv6(prefixes[n.Network], n.IP), n.TokenHash, n.Owner, date(n.Created), n.Revoked, n.Static)
	}
	for id, g := range d.Gateways {
		gateways.add(id, g.NodeID, g.Subnet, g.Subnet6, g.DNS, g.Discovery)
	}
	for hash, v := range d.Invites {
		invites.add(hash, v.Network, v.Owner, date(v.Expires))
	}
	for id, p := range d.DNSPolicies {
		dns.add(id)
		for i, v := range p.Block {
			dnsRules.add(id, "block", v, i)
		}
		for i, v := range p.Allow {
			dnsRules.add(id, "allow", v, i)
		}
	}
	for id, p := range d.AccessPolicies {
		access.add(id, p.Restricted)
		for i, v := range p.Rules {
			rules.add(id, v.Source, v.Destination, v.Protocol, v.Port, i)
		}
	}
	for hash, k := range d.AutomationKeys {
		keys.add(hash, k.ID, k.Name, k.Owner, k.Network, k.Scope, date(k.Expires), k.IdentityVersion, k.Service)
	}
	for _, h := range d.ExecutionHosts {
		hosts.add(h.ID, h.Name, h.TokenHash, h.Revoked)
		if !h.Revoked && h.ClusterSetup.Valid() {
			setups.add(h.ID, h.ClusterSetup.Phase, h.ClusterSetup.Status, date(h.ClusterSetup.At))
		}
		for _, ns := range h.AIWorkspaces {
			watches.add(h.ID, ns)
			if p, ok := h.AIPlans[ns]; ok && p.Valid() && !h.Revoked {
				raw, _ := json.Marshal(p)
				plans.add(h.ID, ns, string(raw))
			}
		}
		for _, w := range h.Workloads {
			workloads.add(h.ID, w.Name, w.Generation, "", w.Desired, w.Revision)
		}
	}
	return []rowSet{networks, retired, nodes, tombstones, gateways, invites, dns, dnsRules, access, rules, keys, hosts, workloads, watches, setups, plans}
}
func (r *NetworkRepository) Initialize(next core.Data) error {
	return r.commit(core.Data{}, next, true)
}
func (r *NetworkRepository) Commit(previous, next core.Data) error {
	return r.commit(previous, next, false)
}
func (r *NetworkRepository) commit(previous, next core.Data, initial bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := WithinTx(ctx, r.db, r.dialect, func(s *Store) error {
		if err := s.checkOwner(ctx, r.owner); err != nil {
			return err
		}
		return commitNetwork(ctx, s, previous, next, initial)
	})
	return checkCommitOutcome(err, r.onUnknownCommit)
}

func commitNetwork(ctx context.Context, s *Store, previous, next core.Data, initial bool) error {
	// The SQL keys enforce unique domains per rule kind. Reject duplicate
	// input rather than silently collapsing a domain slice during persistence.
	for _, p := range next.DNSPolicies {
		for _, domains := range [][]string{p.Block, p.Allow} {
			seen := map[string]bool{}
			for _, domain := range domains {
				if seen[domain] {
					return errors.New("duplicate DNS rule")
				}
				seen[domain] = true
			}
		}
	}
	for _, n := range next.Nodes {
		if next.RetiredNetworks[n.Network] && (!n.Revoked || n.TokenHash != "") {
			return errors.New("active device on retired network")
		}
	}

	if initial {
		if err := s.exec(ctx, "INSERT INTO network_repository_state(id) VALUES(1)"); err != nil {
			return err
		}
	} else {
		if err := s.affected(ctx, "UPDATE network_repository_state SET id=1 WHERE id=1"); err != nil {
			return err
		}
	}
	old, cur := networkRows(previous), networkRows(next)
	for i := len(old) - 1; i >= 0; i-- {
		if err := removeRows(ctx, s, old[i], cur[i]); err != nil {
			return err
		}
	}
	for i := range cur {
		if err := putRows(ctx, s, old[i], cur[i]); err != nil {
			return err
		}
	}
	var last uint64
	if len(previous.Audit) > 0 {
		last = previous.Audit[len(previous.Audit)-1].Sequence
	}
	for _, a := range next.Audit {
		if a.Sequence <= last {
			continue
		}
		if a.Sequence != last+1 {
			return errors.New("noncontiguous network audit sequence")
		}
		if err := s.AppendAudit(ctx, Audit{Source: "network", Sequence: int64(a.Sequence), At: a.At, Actor: a.Actor, Action: a.Action, Target: a.Target}); err != nil {
			return err
		}
		last = a.Sequence
	}
	return nil
}
func (r *NetworkRepository) Load() (core.Data, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var d core.Data
	opts := &sql.TxOptions{}
	if r.dialect == Postgres {
		opts.Isolation = sql.LevelRepeatableRead
		opts.ReadOnly = true
	}
	tx, err := r.db.BeginTx(ctx, opts)
	if err != nil {
		return d, err
	}
	defer tx.Rollback()
	var marker int
	if err = tx.QueryRowContext(ctx, "SELECT id FROM network_repository_state WHERE id=1").Scan(&marker); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return d, err
		}
		var n int
		if err = tx.QueryRowContext(ctx, "SELECT (SELECT COUNT(*) FROM networks)+(SELECT COUNT(*) FROM retired_networks)+(SELECT COUNT(*) FROM devices)+(SELECT COUNT(*) FROM retired_devices)+(SELECT COUNT(*) FROM network_gateways)+(SELECT COUNT(*) FROM network_invites)+(SELECT COUNT(*) FROM dns_policies)+(SELECT COUNT(*) FROM dns_rules)+(SELECT COUNT(*) FROM access_policies)+(SELECT COUNT(*) FROM access_rules)+(SELECT COUNT(*) FROM automation_keys)+(SELECT COUNT(*) FROM execution_hosts)+(SELECT COUNT(*) FROM execution_workloads)+(SELECT COUNT(*) FROM ai_workspace_watches)+(SELECT COUNT(*) FROM cluster_setup_jobs)+(SELECT COUNT(*) FROM ai_launch_plans)+(SELECT COUNT(*) FROM audit_events WHERE source='network')").Scan(&n); err != nil {
			return d, err
		}
		if n == 0 {
			return d, os.ErrNotExist
		}
		return d, errors.New("network initialization marker missing")
	}
	d = core.Data{Nodes: map[string]core.Node{}, Invites: map[string]core.Invite{}, RetiredNetworks: map[string]bool{}, Gateways: map[string]core.Gateway{}, DNSPolicies: map[string]core.DNSPolicy{}, AccessPolicies: map[string]core.AccessPolicy{}, AutomationKeys: map[string]core.AutomationKey{}, ExecutionHosts: map[string]core.ExecutionHost{}}
	read := func(q string, scan func(*sql.Rows) error) error {
		rows, e := tx.QueryContext(ctx, q)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			if e = scan(rows); e != nil {
				return e
			}
		}
		return rows.Err()
	}
	if err = read("SELECT id,name,description,prefix,prefix6 FROM networks ORDER BY position,id", func(rows *sql.Rows) error {
		var n core.Network
		if e := rows.Scan(&n.ID, &n.Name, &n.Description, &n.Prefix, &n.Prefix6); e != nil {
			return e
		}
		d.Networks = append(d.Networks, n)
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT id FROM retired_networks", func(rows *sql.Rows) error {
		var id string
		if e := rows.Scan(&id); e != nil {
			return e
		}
		d.RetiredNetworks[id] = true
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT id,network_id,name,public_key,endpoint,ip,token_hash,owner,created,revoked,static FROM devices", func(rows *sql.Rows) error {
		var n core.Node
		var at string
		if e := rows.Scan(&n.ID, &n.Network, &n.Name, &n.PublicKey, &n.Endpoint, &n.IP, &n.TokenHash, &n.Owner, &at, &n.Revoked, &n.Static); e != nil {
			return e
		}
		var e error
		n.Created, e = parseDate(at)
		if e != nil {
			return e
		}
		d.Nodes[n.ID] = n
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT id,network_id,name,public_key,endpoint,ip,owner,created,static FROM retired_devices", func(rows *sql.Rows) error {
		var n core.Node
		var at string
		if e := rows.Scan(&n.ID, &n.Network, &n.Name, &n.PublicKey, &n.Endpoint, &n.IP, &n.Owner, &at, &n.Static); e != nil {
			return e
		}
		if _, ok := d.Nodes[n.ID]; ok {
			return errors.New("duplicate retired device")
		}
		var e error
		n.Created, e = parseDate(at)
		if e != nil {
			return e
		}
		n.Revoked = true
		d.Nodes[n.ID] = n
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT network_id,node_id,subnet,subnet6,dns,discovery FROM network_gateways", func(rows *sql.Rows) error {
		var id string
		var g core.Gateway
		if e := rows.Scan(&id, &g.NodeID, &g.Subnet, &g.Subnet6, &g.DNS, &g.Discovery); e != nil {
			return e
		}
		d.Gateways[id] = g
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT token_hash,network_id,owner,expires FROM network_invites", func(rows *sql.Rows) error {
		var hash, at string
		var v core.Invite
		if e := rows.Scan(&hash, &v.Network, &v.Owner, &at); e != nil {
			return e
		}
		var e error
		v.Expires, e = parseDate(at)
		if e != nil {
			return e
		}
		d.Invites[hash] = v
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT network_id FROM dns_policies", func(rows *sql.Rows) error {
		var id string
		if e := rows.Scan(&id); e != nil {
			return e
		}
		d.DNSPolicies[id] = core.DNSPolicy{}
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT network_id,kind,domain FROM dns_rules ORDER BY network_id,kind,position,domain", func(rows *sql.Rows) error {
		var id, kind, domain string
		if e := rows.Scan(&id, &kind, &domain); e != nil {
			return e
		}
		v, ok := d.DNSPolicies[id]
		if !ok {
			return errors.New("orphan DNS rule")
		}
		if kind == "allow" {
			v.Allow = append(v.Allow, domain)
		} else if kind == "block" {
			v.Block = append(v.Block, domain)
		} else {
			return errors.New("invalid DNS rule kind")
		}
		d.DNSPolicies[id] = v
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT network_id,restricted FROM access_policies", func(rows *sql.Rows) error {
		var id string
		var v core.AccessPolicy
		if e := rows.Scan(&id, &v.Restricted); e != nil {
			return e
		}
		d.AccessPolicies[id] = v
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT network_id,source,destination,protocol,port FROM access_rules ORDER BY network_id,position,source,destination,protocol,port", func(rows *sql.Rows) error {
		var id string
		var v core.AccessRule
		if e := rows.Scan(&id, &v.Source, &v.Destination, &v.Protocol, &v.Port); e != nil {
			return e
		}
		a, ok := d.AccessPolicies[id]
		if !ok {
			return errors.New("orphan access rule")
		}
		a.Rules = append(a.Rules, v)
		d.AccessPolicies[id] = a
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT token_hash,id,name,owner,network_id,scope,expires,identity_version,service FROM automation_keys", func(rows *sql.Rows) error {
		var hash, at string
		var v core.AutomationKey
		if e := rows.Scan(&hash, &v.ID, &v.Name, &v.Owner, &v.Network, &v.Scope, &at, &v.IdentityVersion, &v.Service); e != nil {
			return e
		}
		var e error
		v.Expires, e = parseDate(at)
		if e != nil {
			return e
		}
		d.AutomationKeys[hash] = v
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT id,name,token_hash,revoked FROM execution_hosts", func(rows *sql.Rows) error {
		var h core.ExecutionHost
		if e := rows.Scan(&h.ID, &h.Name, &h.TokenHash, &h.Revoked); e != nil {
			return e
		}
		h.Workloads = map[string]core.Workload{}
		d.ExecutionHosts[h.ID] = h
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT host_id,namespace FROM ai_workspace_watches ORDER BY host_id,namespace", func(rows *sql.Rows) error {
		var id, ns string
		if e := rows.Scan(&id, &ns); e != nil {
			return e
		}
		h, ok := d.ExecutionHosts[id]
		if !ok {
			return errors.New("orphan AI workspace")
		}
		h.AIWorkspaces = append(h.AIWorkspaces, ns)
		d.ExecutionHosts[id] = h
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT host_id,phase,status,updated_at FROM cluster_setup_jobs", func(rows *sql.Rows) error {
		var id, at string
		var p core.ClusterSetupRecord
		if e := rows.Scan(&id, &p.Phase, &p.Status, &at); e != nil {
			return e
		}
		h, ok := d.ExecutionHosts[id]
		if !ok || !p.Valid() {
			return errors.New("invalid cluster setup checkpoint")
		}
		var e error
		p.At, e = parseDate(at)
		if e != nil {
			return e
		}
		h.ClusterSetup = p
		d.ExecutionHosts[id] = h
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT host_id,namespace,plan_json FROM ai_launch_plans", func(rows *sql.Rows) error {
		var id, ns, raw string
		var p core.AIPlan
		if e := rows.Scan(&id, &ns, &raw); e != nil {
			return e
		}
		h, ok := d.ExecutionHosts[id]
		if !ok || len(raw) > 4096 || json.Unmarshal([]byte(raw), &p) != nil || !p.Valid() || p.Namespace != ns {
			return errors.New("invalid AI launch plan")
		}
		tracked := false
		for _, n := range h.AIWorkspaces {
			if n == ns {
				tracked = true
				break
			}
		}
		if !tracked || h.Revoked {
			return errors.New("orphan AI launch plan")
		}
		if h.AIPlans == nil {
			h.AIPlans = map[string]core.AIPlan{}
		}
		h.AIPlans[ns] = p
		d.ExecutionHosts[id] = h
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT host_id,name,deployment_id,desired_state,revision FROM execution_workloads", func(rows *sql.Rows) error {
		var id string
		var w core.Workload
		if e := rows.Scan(&id, &w.Name, &w.Generation, &w.Desired, &w.Revision); e != nil {
			return e
		}
		h, ok := d.ExecutionHosts[id]
		if !ok {
			return errors.New("orphan workload")
		}
		w.State = "unknown"
		h.Workloads[w.Name] = w
		d.ExecutionHosts[id] = h
		return nil
	}); err != nil {
		return d, err
	}
	if err = read("SELECT sequence,at,actor,action,target FROM (SELECT sequence,at,actor,action,target FROM audit_events WHERE source='network' ORDER BY sequence DESC LIMIT 2000) AS recent ORDER BY sequence", func(rows *sql.Rows) error {
		var a core.Audit
		var at string
		if e := rows.Scan(&a.Sequence, &at, &a.Actor, &a.Action, &a.Target); e != nil {
			return e
		}
		var e error
		a.At, e = parseDate(at)
		if e != nil {
			return e
		}
		d.Audit = append(d.Audit, a)
		return nil
	}); err != nil {
		return d, err
	}
	return d, tx.Commit()
}

// EnsureAIWorkspaceSchema upgrades existing v4 installations after ownership is claimed.
func (r *NetworkRepository) EnsureAIWorkspaceSchema(ctx context.Context) error {
	return WithinTx(ctx, r.db, r.dialect, func(s *Store) error {
		if err := s.checkOwner(ctx, r.owner); err != nil {
			return err
		}
		if err := s.exec(ctx, `CREATE TABLE IF NOT EXISTS ai_workspace_watches (
 host_id TEXT NOT NULL REFERENCES execution_hosts(id) ON DELETE CASCADE,
 namespace TEXT NOT NULL, PRIMARY KEY(host_id,namespace)
)`); err != nil {
			return err
		}
		if err := s.exec(ctx, `CREATE TABLE IF NOT EXISTS cluster_setup_jobs (
 host_id TEXT PRIMARY KEY REFERENCES execution_hosts(id) ON DELETE CASCADE,
 phase TEXT NOT NULL, status TEXT NOT NULL, updated_at TEXT NOT NULL
)`); err != nil {
			return err
		}
		return s.exec(ctx, `CREATE TABLE IF NOT EXISTS ai_launch_plans (
 host_id TEXT NOT NULL REFERENCES execution_hosts(id) ON DELETE CASCADE,
 namespace TEXT NOT NULL, plan_json TEXT NOT NULL, PRIMARY KEY(host_id,namespace)
)`)
	})
}
