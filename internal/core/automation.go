package core

import (
	"strings"
	"time"
)

type AutomationKey struct {
	ID, Name, Owner, Network, Scope string
	Expires                         time.Time
	IdentityVersion                 uint64
	Service                         bool `json:",omitempty"`
}

func (s *Store) CreateAutomationKey(owner, name, net, scope string, days int, version uint64) (string, error) {
	if version == 0 || !ValidName(name) || !(AutomationKey{Owner: owner, IdentityVersion: version, Scope: scope}).ValidScope() || days < 1 || days > 30 {
		return "", ErrInvalid
	}
	secret, e := Secret()
	if e != nil {
		return "", e
	}
	h := Hash(secret)
	if repo, ok := s.repository.(AutomationCreationRepository); ok {
		k := AutomationKey{ID: h[:24], Name: name, Owner: owner, Network: net, Scope: scope, IdentityVersion: version}
		if err := s.createAutomationDirect(repo, owner, h, k, days); err != nil {
			return "", err
		}
		return secret, nil
	}
	e = s.change(func(d *Data) error {
		if _, ok := network(d, net); !ok {
			return ErrInvalid
		}
		if d.AutomationKeys == nil {
			d.AutomationKeys = map[string]AutomationKey{}
		}
		now := time.Now().UTC()
		for h, k := range d.AutomationKeys {
			if (!k.Service && k.IdentityVersion == 0) || !now.Before(k.Expires) || (k.Owner == owner && k.IdentityVersion != version) {
				delete(d.AutomationKeys, h)
			}
		}
		for _, k := range d.AutomationKeys {
			if k.Owner == owner && k.Network == net && strings.EqualFold(k.Name, name) {
				return ErrConflict
			}
		}
		if len(d.AutomationKeys) >= 1000 {
			return ErrFull
		}
		d.AutomationKeys[h] = AutomationKey{ID: h[:24], Name: name, Owner: owner, Network: net, Scope: scope, Expires: now.Add(time.Duration(days) * 24 * time.Hour), IdentityVersion: version}
		d.audit(owner, "automation.create", h[:24])
		return nil
	})
	if e != nil {
		return "", e
	}
	return secret, nil
}
func (s *Store) AutomationKey(token string) (AutomationKey, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.data.AutomationKeys[Hash(token)]
	return k, ok && k.ValidScope() && len(token) == 43 && time.Now().Before(k.Expires)
}
func (s *Store) AutomationKeys(owner string, version uint64) []AutomationKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []AutomationKey{}
	for _, k := range s.data.AutomationKeys {
		if !k.Service && k.Owner == owner && k.IdentityVersion != 0 && k.IdentityVersion == version && time.Now().Before(k.Expires) {
			out = append(out, k)
		}
	}
	return out
}
func (s *Store) RevokeAutomationKey(owner, id string) error {
	if repo, ok := s.repository.(AutomationRevocationRepository); ok {
		return s.revokeAutomationDirect(repo, owner, id, false)
	}
	return s.change(func(d *Data) error {
		for h, k := range d.AutomationKeys {
			if !k.Service && k.ID == id && k.Owner == owner {
				delete(d.AutomationKeys, h)
				d.audit(owner, "automation.revoke", id)
				return nil
			}
		}
		return ErrDenied
	})
}
func (s *Store) RevokeAutomationDevice(k AutomationKey, id string) error {
	if !k.ValidScope() || k.Service || (k.Scope != "devices" && k.Scope != "network") {
		return ErrDenied
	}
	return s.change(func(d *Data) error {
		n, ok := d.Nodes[id]
		if !ok || n.Owner != k.Owner || n.Network != k.Network || !n.Static || d.Gateways[n.Network].NodeID == id {
			return ErrDenied
		}
		if n.Revoked {
			return nil
		}
		n.Revoked = true
		n.TokenHash = ""
		d.Nodes[id] = n
		d.audit(k.Owner+" / key "+k.ID, "automation.device.revoke", id)
		return nil
	})
}

// ExistingStaticEnrollment makes an exact enrollment retry safe without storing
// or recovering the original enrollment token. Static clients need only the
// public peer configuration. Never disclose another owner's configuration or
// revive a revoked public key.
func (s *Store) ExistingStaticEnrollment(net, owner string, r JoinRequest) (string, Config, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range s.data.Nodes {
		if n.PublicKey != r.PublicKey {
			continue
		}
		if n.Network != net || n.Owner != owner || !n.Static || n.Revoked || n.Name != r.Name || n.Endpoint != r.Endpoint {
			return "", Config{}, false, ErrConflict
		}
		cfg, e := s.configLocked(n)
		return n.ID, cfg, true, e
	}
	return "", Config{}, false, nil
}

// CreateServiceKey grants an independent, read-only network identity. Only the
// administrator-facing controller may call this operation.
func (s *Store) CreateServiceKey(actor, name, net string, days int) (string, error) {
	if !ValidName(name) || days < 1 || days > 30 {
		return "", ErrInvalid
	}
	secret, err := Secret()
	if err != nil {
		return "", err
	}
	hash := Hash(secret)
	if repo, ok := s.repository.(AutomationCreationRepository); ok {
		k := AutomationKey{ID: hash[:24], Name: name, Network: net, Scope: "read", Service: true}
		if err := s.createAutomationDirect(repo, actor, hash, k, days); err != nil {
			return "", err
		}
		return secret, nil
	}
	err = s.change(func(d *Data) error {
		if _, ok := network(d, net); !ok {
			return ErrInvalid
		}
		if d.AutomationKeys == nil {
			d.AutomationKeys = map[string]AutomationKey{}
		}
		now := time.Now().UTC()
		for h, k := range d.AutomationKeys {
			if !now.Before(k.Expires) {
				delete(d.AutomationKeys, h)
				continue
			}
			if k.Service && k.Network == net && strings.EqualFold(k.Name, name) {
				return ErrConflict
			}
		}
		if len(d.AutomationKeys) >= 1000 {
			return ErrFull
		}
		d.AutomationKeys[hash] = AutomationKey{ID: hash[:24], Name: name, Network: net, Scope: "read", Service: true, Expires: now.Add(time.Duration(days) * 24 * time.Hour)}
		d.audit(actor, "service-identity.create", hash[:24])
		return nil
	})
	if err != nil {
		return "", err
	}
	return secret, nil
}
func (s *Store) ServiceKeys() []AutomationKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []AutomationKey{}
	for _, k := range s.data.AutomationKeys {
		if k.Service && time.Now().Before(k.Expires) {
			out = append(out, k)
		}
	}
	return out
}
func (s *Store) RevokeServiceKey(actor, id string) error {
	if repo, ok := s.repository.(AutomationRevocationRepository); ok {
		return s.revokeAutomationDirect(repo, actor, id, true)
	}
	return s.change(func(d *Data) error {
		for h, k := range d.AutomationKeys {
			if k.Service && k.ID == id {
				delete(d.AutomationKeys, h)
				d.audit(actor, "service-identity.revoke", id)
				return nil
			}
		}
		return ErrDenied
	})
}

// ControllerScope is a separate, explicitly issued administrator credential.
// Network remains a revocation anchor; no network key gains this authority.
func (k AutomationKey) ControllerScope() bool {
	return !k.Service && (k.Scope == "controller-read" || k.Scope == "controller")
}

// ValidScope is shared by credential validation and the controller's tool gate.
func (k AutomationKey) ValidScope() bool {
	if k.Service {
		return k.Scope == "read" && k.Owner == "" && k.IdentityVersion == 0
	}
	return k.Owner != "" && k.IdentityVersion != 0 && (k.Scope == "read" || k.Scope == "devices" || k.Scope == "network" || k.ControllerScope())
}

type AutomationAuditRepository interface {
	CommitAutomationAudit(Audit) error
}

// AuditAutomation records authenticated tool attempts and outcomes without
// storing arguments, bearer tokens, response bodies or untrusted tool names.
func (s *Store) AuditAutomation(k AutomationKey, tool, outcome string) error {
	if !k.ValidScope() || (outcome != "attempt" && outcome != "success" && outcome != "denied" && outcome != "error") {
		return ErrInvalid
	}
	actor := "key " + k.ID
	if k.Service {
		actor = "service " + k.ID
	} else {
		actor = k.Owner + " / " + actor
	}
	action := "automation.tool." + outcome
	target := k.Network + "/" + tool
	if repo, ok := s.repository.(AutomationAuditRepository); ok {
		s.mu.Lock()
		defer s.mu.Unlock()
		a := s.nextAudit(actor, action, target)
		if err := repo.CommitAutomationAudit(a); err != nil {
			return err
		}
		s.appendAudit(a)
		return nil
	}
	return s.change(func(d *Data) error { d.audit(actor, action, target); return nil })
}
