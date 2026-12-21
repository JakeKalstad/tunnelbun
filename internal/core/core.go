package core

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var ErrDenied = errors.New("invalid, expired or revoked credential")
var ErrInvalid = errors.New("invalid request")
var ErrFull = errors.New("network is full")
var nameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)

func ValidName(s string) bool { return nameRE.MatchString(s) }
func ValidKey(s string) bool {
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	return e == nil && len(b) == 32 && base64.StdEncoding.EncodeToString(b) == s && s != base64.StdEncoding.EncodeToString(make([]byte, 32))
}
func ValidEndpoint(s string) bool {
	if s == "" {
		return true
	}
	a, e := netip.ParseAddrPort(s)
	return e == nil && a.Port() != 0 && a.Addr().Zone() == "" && !a.Addr().IsUnspecified() && !a.Addr().IsMulticast() && !a.Addr().IsLoopback() && !a.Addr().IsLinkLocalUnicast() && !a.Addr().Is4In6() && a.Addr().IsGlobalUnicast()
}
func Secret() (string, error) {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		return "", e
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func Hash(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

type Network struct{ ID, Prefix, Prefix6, Name, Description string }
type Node struct {
	ID, Network, Name, PublicKey, Endpoint, IP, TokenHash, Owner string
	IP6                                                          string `json:"-"`
	Created, LastSeen                                            time.Time
	Revoked, Static                                              bool
}
type Invite struct {
	Network, Owner string
	Expires        time.Time
}
type Gateway struct {
	NodeID, Subnet, Subnet6 string
	DNS, Discovery          bool
}
type DNSPolicy struct{ Block, Allow []string }
type Data struct {
	ExecutionHosts  map[string]ExecutionHost `json:",omitempty"`
	AccessPolicies  map[string]AccessPolicy  `json:",omitempty"`
	AutomationKeys  map[string]AutomationKey `json:",omitempty"`
	DNSPolicies     map[string]DNSPolicy
	Gateways        map[string]Gateway
	Networks        []Network
	RetiredNetworks map[string]bool
	Nodes           map[string]Node
	Invites         map[string]Invite
	Audit           []Audit
}
type Audit struct {
	At                    time.Time
	Actor, Action, Target string
	Sequence              uint64 `json:",omitempty"`
}
type JoinRequest struct{ Name, PublicKey, Endpoint string }
type JoinResponse struct{ ID, Token string }
type Peer struct{ ID, Name, PublicKey, Endpoint, IP, IP6 string }
type ApplicationDNSRecord struct{ Name, IP string }
type Config struct {
	ApplicationDNS                              []ApplicationDNSRecord `json:",omitempty"`
	ZeroDataRetention                           bool
	AccessRestricted                            bool
	AccessRules                                 []AccessGrant
	ControllerVersion                           string
	DNSBlock, DNSAllow                          []string
	Prefix6, IP6, Subnet6, GatewaySubnet6, DNS6 string
	Discovery                                   bool
	GatewayRevision                             string
	Gateway                                     bool
	GatewaySubnet                               string
	GatewayDNS                                  bool
	ViaGateway                                  bool
	Subnet, DNS                                 string
	Network, Prefix, IP                         string
	Peers                                       []Peer
}
type Store struct {
	mu                                    sync.Mutex
	path                                  string
	repository                            StateRepository[Data]
	data                                  Data
	discovery                             map[string]DiscoveryReport
	health                                map[string]Health
	dnsReports                            map[string]DNSReport
	infrastructure                        map[string]Infrastructure
	hostObservations                      map[string]hostObservation
	nodeSeen                              map[string]time.Time
	peerIndex                             map[string][]string
	reconciled                            bool
	reconciledIdentity, reconciledNetwork uint64
	lastHealthSweep                       time.Time
}

func Open(path string) (*Store, error) {
	return OpenRegistry(path, FileRegistry(path))
}

func OpenRegistry(path string, registry Registry) (*Store, error) {
	return OpenRepository(path, AdaptRegistry[Data](registry))
}

// OpenRepository accepts a typed backend without serializing domain state.
func OpenRepository(path string, repository StateRepository[Data]) (*Store, error) {
	if repository == nil {
		return nil, errors.New("network repository required")
	}
	s := &Store{path: path, repository: repository}
	var e error
	s.data, e = repository.Load()
	if e == nil {
		if s.data.Nodes == nil || s.data.Invites == nil {
			return nil, errors.New("invalid state")
		}
		ids := map[string]bool{}
		for _, n := range s.data.Networks {
			if ids[n.ID] || !ValidNetworkID(n.ID) || !freePrefix(&s.data, n.ID, n.Prefix) {
				return nil, fmt.Errorf("invalid or overlapping stored network %q", n.ID)
			}
			ids[n.ID] = true
		}
		before := clone(s.data)
		dirty, err := s.ensureIPv6()
		if err != nil {
			return nil, err
		}
		if e = validateStoredAccess(s.data); e != nil {
			return nil, e
		}
		if dirty {
			if e = repository.Commit(before, s.data); e != nil {
				return nil, e
			}
		}
		return s, nil
	}
	if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	s.data = Data{Networks: []Network{}, Nodes: map[string]Node{}, Invites: map[string]Invite{}}
	if _, e = s.ensureIPv6(); e != nil {
		return nil, e
	}
	if e = s.repository.Initialize(s.data); e != nil {
		return nil, e
	}
	return s, nil
}

// ReadPrivateState refuses accidentally public state and symbolic links. The
// state directory must be trusted; the caller owns the state lock in production.
func ReadPrivateState(path string) ([]byte, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("%s must be a private regular file (0600); do not use a symlink", path)
	}
	return os.ReadFile(path)
}

// Save writes a private, atomic snapshot; the parent must be trusted and local.
func Save(path string, v any) error {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	dir := filepath.Dir(path)
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".tunnelbun-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	// Open the parent before committing so an inaccessible directory cannot
	// leave memory and disk on different snapshots. Sync its rename metadata.
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	if e = d.Sync(); e != nil {
		// Rename has already committed; returning failure would leave the caller
		// using an older in-memory snapshot. Report the durability degradation.
		log.Printf("WARNING: state rename committed but directory sync failed: %v", e)
	}
	return nil
}
func clone(d Data) Data {
	n := Data{DNSPolicies: make(map[string]DNSPolicy), Gateways: make(map[string]Gateway), Networks: append([]Network(nil), d.Networks...), Nodes: make(map[string]Node, len(d.Nodes)), Invites: make(map[string]Invite, len(d.Invites)), Audit: append([]Audit(nil), d.Audit...)}
	n.ExecutionHosts = make(map[string]ExecutionHost, len(d.ExecutionHosts))
	for k, h := range d.ExecutionHosts {
		w := make(map[string]Workload, len(h.Workloads))
		for name, v := range h.Workloads {
			w[name] = v
		}
		h.Workloads = w
		h.AIWorkspaces = append([]string(nil), h.AIWorkspaces...)
		plans := make(map[string]AIPlan, len(h.AIPlans))
		for name, p := range h.AIPlans {
			plans[name] = p
		}
		h.AIPlans = plans
		n.ExecutionHosts[k] = h
	}
	n.AccessPolicies = make(map[string]AccessPolicy, len(d.AccessPolicies))
	for k, v := range d.AccessPolicies {
		v.Rules = append([]AccessRule(nil), v.Rules...)
		n.AccessPolicies[k] = v
	}
	n.AutomationKeys = make(map[string]AutomationKey, len(d.AutomationKeys))
	for k, v := range d.AutomationKeys {
		n.AutomationKeys[k] = v
	}
	n.RetiredNetworks = make(map[string]bool, len(d.RetiredNetworks))
	for k, v := range d.RetiredNetworks {
		n.RetiredNetworks[k] = v
	}
	for k, v := range d.DNSPolicies {
		n.DNSPolicies[k] = DNSPolicy{append([]string(nil), v.Block...), append([]string(nil), v.Allow...)}
	}
	for k, v := range d.Gateways {
		n.Gateways[k] = v
	}
	for k, v := range d.Nodes {
		n.Nodes[k] = v
	}
	for k, v := range d.Invites {
		n.Invites[k] = v
	}
	return n
}
func (s *Store) change(fn func(*Data) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := clone(s.data)
	if e := fn(&d); e != nil {
		return e
	}
	if e := s.repository.Commit(s.data, d); e != nil {
		return e
	}
	s.publishData(d)
	return nil
}
func (s *Store) Snapshot() Data {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := clone(s.data)
	for k, n := range d.Nodes {
		n.TokenHash = ""
		n.LastSeen = s.nodeSeen[k]
		if nw, ok := network(&d, n.Network); ok {
			n.IP6 = OverlayIPv6(nw.Prefix6, n.IP)
		}
		d.Nodes[k] = n
	}
	for k, h := range d.ExecutionHosts {
		h.TokenHash = ""
		h.Seen = time.Time{}
		obs := s.hostObservations[k]
		if !h.Revoked {
			h.Seen = obs.seen
		}
		for name, w := range h.Workloads {
			w = mergeObservation(w, obs.workloads[name])
			if h.Revoked {
				w = mergeObservation(w, Workload{})
			}
			h.Workloads[name] = w
		}
		d.ExecutionHosts[k] = h
	}
	d.Invites = nil
	d.AutomationKeys = nil
	return d
}
func (d *Data) audit(actor, action, target string) {
	var sequence uint64
	if len(d.Audit) > 0 {
		sequence = d.Audit[len(d.Audit)-1].Sequence
		if sequence == 0 {
			for i := range d.Audit {
				d.Audit[i].Sequence = uint64(i + 1)
			}
			sequence = uint64(len(d.Audit))
		}
	}
	d.Audit = append(d.Audit, Audit{time.Now().UTC(), actor, action, target, sequence + 1})

}
func network(d *Data, id string) (Network, bool) {
	for _, n := range d.Networks {
		if n.ID == id {
			return n, true
		}
	}
	return Network{}, false
}
func (s *Store) NewInvite(net, owner string) (string, error) {
	token, e := Secret()
	if e != nil {
		return "", e
	}
	e = s.change(func(d *Data) error {
		if _, ok := network(d, net); !ok {
			return ErrInvalid
		}
		now := time.Now()
		for k, v := range d.Invites {
			if !now.Before(v.Expires) {
				delete(d.Invites, k)
			}
		}
		if len(d.Invites) >= 1000 {
			return ErrFull
		}
		d.Invites[Hash(token)] = Invite{net, owner, now.Add(15 * time.Minute)}
		d.audit(owner, "invite.create", net)
		return nil
	})
	if e != nil {
		return "", e
	}
	return token, nil
}
func (s *Store) Join(invite string, r JoinRequest) (JoinResponse, error) {
	return s.join(invite, r, false, nil, "")
}

// JoinStatic marks exported WireGuard clients so provisioning is not counted as an agent heartbeat.
func (s *Store) JoinStatic(invite string, r JoinRequest) (JoinResponse, error) {
	return s.join(invite, r, true, nil, "")
}

// EnrollAuthorized is only for trusted handlers after checking live identity access.
func (s *Store) EnrollAuthorized(net, owner string, r JoinRequest, static bool, actor ...string) (JoinResponse, error) {
	if owner == "" {
		return JoinResponse{}, ErrDenied
	}
	auditActor := owner
	if len(actor) > 0 {
		auditActor = actor[0]
	}
	return s.join("", r, static, &Invite{Network: net, Owner: owner}, auditActor)
}
func (s *Store) join(invite string, r JoinRequest, static bool, authorized *Invite, actor string) (JoinResponse, error) {
	var out JoinResponse
	if !ValidName(r.Name) || !ValidKey(r.PublicKey) || !ValidEndpoint(r.Endpoint) {
		return out, ErrInvalid
	}
	id, e := Secret()
	if e != nil {
		return out, e
	}
	token, e := Secret()
	if e != nil {
		return out, e
	}
	id = id[:22]
	s.mu.Lock()
	defer s.mu.Unlock()
	prepare := func(d *Data) (Node, string, Invite, string, error) {
		h := Hash(invite)
		inv, ok := d.Invites[h]
		now := time.Now().UTC()
		if authorized != nil {
			inv = *authorized
		} else if !ok || !now.Before(inv.Expires) {
			return Node{}, "", Invite{}, "", ErrDenied
		}
		n, ok := network(d, inv.Network)
		if !ok {
			return Node{}, "", Invite{}, "", ErrInvalid
		}
		p, e := netip.ParsePrefix(n.Prefix)
		if e != nil {
			return Node{}, "", Invite{}, "", e
		}
		used := map[string]bool{}
		for _, v := range d.Nodes {
			if v.PublicKey == r.PublicKey {
				return Node{}, "", Invite{}, "", ErrInvalid
			}
			if v.Network == n.ID {
				if static && !v.Revoked && v.Owner == inv.Owner && strings.EqualFold(v.Name, r.Name) {
					return Node{}, "", Invite{}, "", fmt.Errorf("%w: an enrolled device already has that name", ErrConflict)
				}
				used[v.IP] = true
			}
		}
		a := p.Addr().Next()
		for a.IsValid() && p.Contains(a) && used[a.String()] {
			a = a.Next()
		}
		if !a.IsValid() || !p.Contains(a) || !p.Contains(a.Next()) {
			return Node{}, "", Invite{}, "", ErrFull
		}
		node := Node{ID: id, Network: n.ID, Name: r.Name, PublicKey: r.PublicKey, Endpoint: r.Endpoint, IP: a.String(), TokenHash: Hash(token), Owner: inv.Owner, Created: now, Static: static}
		if authorized != nil {
			h = ""
		}
		if actor == "" {
			actor = inv.Owner
		}
		return node, h, inv, n.Prefix6, nil
	}
	node, hash, inv, prefix6, e := prepare(&s.data)
	if e != nil {
		return out, e
	}
	if repo, ok := s.repository.(DeviceEnrollmentRepository); ok {
		a := s.nextAudit(actor, "node.join", id)
		if e = repo.CommitDeviceEnrollment(node, prefix6, hash, inv, a); e != nil {
			return out, e
		}
		s.data.Nodes[id] = node
		if hash != "" {
			delete(s.data.Invites, hash)
		}
		s.peerIndex = nil
		s.appendAudit(a)
		return JoinResponse{id, token}, nil
	}
	d := clone(s.data)
	d.Nodes[id] = node
	if hash != "" {
		delete(d.Invites, hash)
	}
	d.audit(actor, "node.join", id)
	e = s.repository.Commit(s.data, d)
	if e == nil {
		s.publishData(d)
		out = JoinResponse{id, token}
	}
	if e != nil {
		return JoinResponse{}, e
	}
	return out, nil
}
func (s *Store) Revoke(id, actor string) error {
	if repo, ok := s.repository.(DeviceRevocationRepository); ok {
		return s.revokeDevice(repo, id, actor)
	}
	return s.change(func(d *Data) error { return revokeDeviceData(d, id, actor) })
}
func revokeDeviceData(d *Data, id, actor string) error {
	n, ok := d.Nodes[id]
	if !ok {
		return ErrInvalid
	}
	if d.Gateways[n.Network].NodeID == id {
		delete(d.Gateways, n.Network)
	}
	n.Revoked = true
	n.TokenHash = ""
	d.Nodes[id] = n
	d.audit(actor, "node.revoke", id)
	return nil
}
func (s *Store) Config(id, token string) (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.data.Nodes[id]
	if !ok || n.Revoked || token == "" || n.TokenHash != Hash(token) {
		return Config{}, ErrDenied
	}
	return s.configLocked(n)
}

// configLocked requires the store mutex and an already authorized device.
func (s *Store) configLocked(n Node) (Config, error) {
	id := n.ID
	network, ok := network(&s.data, n.Network)
	if !ok {
		return Config{}, ErrInvalid
	}
	out := Config{Network: n.Network, Prefix: network.Prefix, IP: n.IP, Prefix6: network.Prefix6, IP6: OverlayIPv6(network.Prefix6, n.IP), Peers: []Peer{}}
	g := s.data.Gateways[n.Network]
	policy := s.data.AccessPolicies[n.Network]
	if policy.Restricted && !GatewayEligible(s.data, n.Network) {
		return Config{}, ErrDenied
	}
	if gn, ok := s.data.Nodes[g.NodeID]; ok && !gn.Revoked && gn.Endpoint != "" {
		out.Gateway = n.ID == gn.ID
		if out.Gateway {
			out.GatewayRevision = GatewayPolicyRevision(s.data, n.Network)
			out.AccessRestricted = policy.Restricted
			if policy.Restricted {
				out.AccessRules = accessGrants(s.data, n.Network, policy)
			}
		}
		out.ViaGateway = !out.Gateway
		if out.Gateway {
			out.GatewaySubnet = g.Subnet
			out.GatewaySubnet6 = g.Subnet6
			out.Discovery = g.Discovery
			out.GatewayDNS = g.DNS
			policy := s.data.DNSPolicies[n.Network]
			out.DNSBlock = append([]string(nil), policy.Block...)
			out.DNSAllow = append([]string(nil), policy.Allow...)
		}
		if out.ViaGateway {
			out.Subnet = g.Subnet
			out.Subnet6 = g.Subnet6
			if g.DNS {
				out.DNS = gn.IP
				out.DNS6 = OverlayIPv6(network.Prefix6, gn.IP)
			}
		}
	}
	if !out.ViaGateway && s.peerIndex == nil {
		s.peerIndex = make(map[string][]string)
		for id, peer := range s.data.Nodes {
			if !peer.Revoked {
				s.peerIndex[peer.Network] = append(s.peerIndex[peer.Network], id)
			}
		}
		for _, ids := range s.peerIndex {
			sort.Strings(ids)
		}
	}
	ids := s.peerIndex[n.Network]
	if out.ViaGateway {
		ids = []string{g.NodeID}
	}
	for _, peerID := range ids {
		p := s.data.Nodes[peerID]
		if out.ViaGateway && p.ID != g.NodeID {
			continue
		}
		if p.ID != id && !p.Revoked && p.Network == n.Network {
			out.Peers = append(out.Peers, Peer{ID: p.ID, Name: p.Name, PublicKey: p.PublicKey, Endpoint: p.Endpoint, IP: p.IP, IP6: OverlayIPv6(network.Prefix6, p.IP)})
		}
	}
	if !n.Static {
		if s.nodeSeen == nil {
			s.nodeSeen = make(map[string]time.Time)
		}
		s.nodeSeen[id] = time.Now().UTC()
	}
	return out, nil
}

// SetGateway selects a trusted, reachable Linux router for one network. An empty id clears it.
func (s *Store) SetGateway(networkID, id, subnet, actor string, dns bool) error {
	return s.SetGatewayDual(networkID, id, subnet, "", actor, dns, false)
}
func (s *Store) SetGatewayDual(networkID, id, subnet, subnet6, actor string, dns, discovery bool) error {
	return s.change(func(d *Data) error {
		if _, ok := network(d, networkID); !ok {
			return fmt.Errorf("%w: selected network no longer exists", ErrInvalid)
		}
		if id == "" {
			if d.AccessPolicies[networkID].Restricted {
				return fmt.Errorf("%w: restricted network requires a gateway; disable policy explicitly first", ErrConflict)
			}
			delete(d.Gateways, networkID)
			d.audit(actor, "gateway.clear", networkID)
			return nil
		}
		if d.AccessPolicies[networkID].Restricted && (subnet != "" || subnet6 != "" || discovery || (d.Gateways[networkID].NodeID != "" && d.Gateways[networkID].NodeID != id)) {
			return fmt.Errorf("%w: restricted networks cannot replace an active gateway or advertise LAN routes or discovery; revoke the old gateway before replacement", ErrConflict)
		}
		n, ok := d.Nodes[id]
		switch {
		case !ok || n.Revoked:
			return fmt.Errorf("%w: selected device no longer exists or was revoked; refresh the device list", ErrInvalid)
		case n.Network != networkID:
			return fmt.Errorf("%w: selected device belongs to another network", ErrInvalid)
		case n.Static:
			return fmt.Errorf("%w: a static WireGuard client cannot be a managed gateway", ErrInvalid)
		case n.Endpoint == "" || !ValidEndpoint(n.Endpoint):
			return fmt.Errorf("%w: selected gateway has no valid WireGuard endpoint; repair its endpoint first", ErrInvalid)
		}
		if subnet != "" && !ValidSubnet(subnet) {
			return fmt.Errorf("%w: IPv4 LAN must be a private network CIDR (/16 to /32), not a host address; use e.g. 192.168.1.0/24", ErrInvalid)
		}
		if subnet != "" {
			p, _ := netip.ParsePrefix(subnet)
			for _, v := range d.Networks {
				q, _ := netip.ParsePrefix(v.Prefix)
				if p.Overlaps(q) {
					return fmt.Errorf("%w: IPv4 LAN %s overlaps overlay %s (%s); choose a non-overlapping LAN or change the overlay before enrolment", ErrConflict, subnet, v.ID, v.Prefix)
				}
			}
		}
		if subnet != "" {
			p, _ := netip.ParsePrefix(subnet)
			for id, other := range d.Gateways {
				if id != networkID && other.Subnet != "" {
					q, e := netip.ParsePrefix(other.Subnet)
					if e != nil || p.Overlaps(q) {
						return fmt.Errorf("%w: IPv4 LAN %s overlaps LAN %s already advertised by network %s", ErrConflict, subnet, other.Subnet, id)
					}
				}
			}
		}
		if discovery && subnet == "" && subnet6 == "" {
			return fmt.Errorf("%w: discovery requires advertised LAN", ErrInvalid)
		}
		if subnet6 != "" {
			if !ValidSubnet6(subnet6) {
				return fmt.Errorf("%w: IPv6 LAN must be a network prefix (/48 to /128) in fd00::/8 or 2000::/3; leave blank for link-local-only IPv6", ErrInvalid)
			}
			p := netip.MustParsePrefix(subnet6)
			for _, v := range d.Networks {
				if p.Overlaps(netip.MustParsePrefix(v.Prefix6)) {
					return fmt.Errorf("%w: IPv6 LAN %s overlaps overlay %s (%s)", ErrConflict, subnet6, v.ID, v.Prefix6)
				}
			}
			for k, v := range d.Gateways {
				if k != networkID && v.Subnet6 != "" && p.Overlaps(netip.MustParsePrefix(v.Subnet6)) {
					return fmt.Errorf("%w: IPv6 LAN %s overlaps LAN %s already advertised by network %s", ErrConflict, subnet6, v.Subnet6, k)
				}
			}
		}
		if d.AccessPolicies[networkID].Restricted {
			for _, r := range d.AccessPolicies[networkID].Rules {
				if r.Source == id {
					return fmt.Errorf("%w: choose a newly enrolled gateway not referenced as a rule source", ErrConflict)
				}
			}
		}
		if d.Gateways == nil {
			d.Gateways = map[string]Gateway{}
		}
		d.Gateways[networkID] = Gateway{NodeID: id, Subnet: subnet, Subnet6: subnet6, DNS: dns, Discovery: discovery}
		d.audit(actor, "gateway.set", id)
		return nil
	})
}
func ValidSubnet(s string) bool {
	p, e := netip.ParsePrefix(s)
	if e != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() < 16 {
		return false
	}
	for _, v := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		q := netip.MustParsePrefix(v)
		if p.Bits() >= q.Bits() && q.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// ReconcileAccess removes credentials and peers whose owners no longer have network access.
// The caller must provide a side-effect-free authorization function.
func (s *Store) ReconcileAccess(allowed func(owner, network string) bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reconciled = false
	return s.reconcileAccessLocked(allowed)
}

// ReconcileAccessVersioned avoids scanning unchanged registries on each
// device poll. Read the identity revision while holding the network lock,
// preserving the network→identity locking order of atomic permission changes.
func (s *Store) ReconcileAccessVersioned(identityRevision func() uint64, allowed func(owner, network string) bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	revision := identityRevision()
	networkRevision := func() uint64 {
		if len(s.data.Audit) == 0 {
			return 0
		}
		return s.data.Audit[len(s.data.Audit)-1].Sequence
	}
	if s.reconciled && s.reconciledIdentity == revision && s.reconciledNetwork == networkRevision() {
		return nil
	}
	s.reconciled = false
	// Many devices share one owner/network pair. Memoize just for this scan.
	type pair struct{ owner, network string }
	memo := map[pair]bool{}
	err := s.reconcileAccessLocked(func(owner, network string) bool {
		key := pair{owner, network}
		if value, ok := memo[key]; ok {
			return value
		}
		value := allowed(owner, network)
		memo[key] = value
		return value
	})
	if err == nil {
		s.reconciled = true
		s.reconciledIdentity = revision
		s.reconciledNetwork = networkRevision()
	}
	return err
}

func (s *Store) reconcileAccessLocked(allowed func(owner, network string) bool) error {
	if !accessNeedsReconciliation(&s.data, allowed) {
		return nil
	}
	d := clone(s.data)
	reconcileAccessData(&d, allowed)
	if e := s.repository.Commit(s.data, d); e != nil {
		return e
	}
	s.publishData(d)
	return nil
}

// The authorization callback is pure and runs under the domain lock.
func accessNeedsReconciliation(d *Data, allowed func(owner, network string) bool) bool {
	for _, n := range d.Nodes {
		if !n.Revoked && !allowed(n.Owner, n.Network) {
			return true
		}
	}
	for _, k := range d.AutomationKeys {
		if !k.Service && !allowed(k.Owner, k.Network) {
			return true
		}
	}
	for _, i := range d.Invites {
		if !allowed(i.Owner, i.Network) {
			return true
		}
	}
	return false
}

func reconcileAccessData(d *Data, allowed func(owner, network string) bool) bool {
	dirty := false
	for id, n := range d.Nodes {
		if !n.Revoked && !allowed(n.Owner, n.Network) {
			n.Revoked = true
			n.TokenHash = ""
			d.Nodes[id] = n
			if d.Gateways[n.Network].NodeID == id {
				delete(d.Gateways, n.Network)
			}
			d.audit("identity-policy", "node.revoke", id)
			dirty = true
		}
	}
	for k, v := range d.AutomationKeys {
		if !v.Service && !allowed(v.Owner, v.Network) {
			delete(d.AutomationKeys, k)
			d.audit("identity-policy", "automation.revoke", v.ID)
			dirty = true
		}
	}
	for k, v := range d.Invites {
		if !allowed(v.Owner, v.Network) {
			delete(d.Invites, k)
			d.audit("identity-policy", "invite.revoke", v.Network+"/"+v.Owner)
			dirty = true
		}
	}
	return dirty
}

func (s *Store) SetDNSPolicy(net, actor string, policy DNSPolicy) error {
	return s.change(func(d *Data) error {
		if _, ok := network(d, net); !ok {
			return ErrInvalid
		}
		if d.DNSPolicies == nil {
			d.DNSPolicies = map[string]DNSPolicy{}
		}
		d.DNSPolicies[net] = DNSPolicy{append([]string(nil), policy.Block...), append([]string(nil), policy.Allow...)}
		d.audit(actor, "dns.policy", net)
		return nil
	})
}
