package core

import (
	"sort"
	"strings"
	"time"
)

// DeviceRevocationRepository is an optional targeted persistence contract.
// Implementations commit the device, gateway removal and audit event together.
type DeviceRevocationRepository interface {
	CommitDeviceRevocation(Node, bool, Audit) error
}

func (s *Store) revokeDevice(repo DeviceRevocationRepository, id, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.data.Nodes[id]
	if !ok {
		return ErrInvalid
	}
	// Retired devices are tombstones, not rows in devices. Preserve the existing
	// behavior of accepting repeated revocation using the general repository.
	if s.data.RetiredNetworks[n.Network] {
		d := clone(s.data)
		if err := revokeDeviceData(&d, id, actor); err != nil {
			return err
		}
		if err := s.repository.Commit(s.data, d); err != nil {
			return err
		}
		s.publishData(d)
		return nil
	}
	gateway := s.data.Gateways[n.Network].NodeID == id
	a := s.nextAudit(actor, "node.revoke", id)
	if err := repo.CommitDeviceRevocation(n, gateway, a); err != nil {
		return err
	}
	n.Revoked, n.TokenHash = true, ""
	s.data.Nodes[id] = n
	if gateway {
		delete(s.data.Gateways, n.Network)
		delete(s.discovery, id)
	}
	delete(s.health, id)
	delete(s.nodeSeen, id)
	s.peerIndex = nil
	s.appendAudit(a)
	return nil
}

// Targeted repository contracts preserve the same locked validation as snapshot writes.
type DeviceEnrollmentRepository interface {
	CommitDeviceEnrollment(Node, string, string, Invite, Audit) error
}
type DeviceEndpointRepository interface {
	CommitDeviceEndpoint(Node, string, Audit) error
}
type AutomationRevocationRepository interface {
	CommitAutomationRevocation(string, AutomationKey, Audit) error
}
type WorkloadDesiredRepository interface {
	CommitWorkloadDesired(string, Workload, string, Audit) error
}

// Helpers require the domain mutex. Only durable successes append an audit event.
func (s *Store) nextAudit(actor, action, target string) Audit {
	var seq uint64
	if l := len(s.data.Audit); l > 0 {
		seq = s.data.Audit[l-1].Sequence
		if seq == 0 {
			seq = uint64(l)
		}
	}
	return Audit{time.Now().UTC(), actor, action, target, seq + 1}
}
func (s *Store) appendAudit(a Audit) {
	if len(s.data.Audit) >= 2000 {
		copy(s.data.Audit, s.data.Audit[len(s.data.Audit)-1999:])
		s.data.Audit = s.data.Audit[:2000]
		s.data.Audit[1999] = a
	} else {
		s.data.Audit = append(s.data.Audit, a)
	}
}
func (s *Store) revokeAutomationDirect(repo AutomationRevocationRepository, actor, id string, service bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for hash, k := range s.data.AutomationKeys {
		if k.ID != id || k.Service != service || (!service && k.Owner != actor) {
			continue
		}
		action := "automation.revoke"
		if service {
			action = "service-identity.revoke"
		}
		a := s.nextAudit(actor, action, id)
		if err := repo.CommitAutomationRevocation(hash, k, a); err != nil {
			return err
		}
		delete(s.data.AutomationKeys, hash)
		s.appendAudit(a)
		return nil
	}
	return ErrDenied
}

// RemovedAutomationKey records the exact prior row to be pruned atomically.
type RemovedAutomationKey struct {
	Hash string
	Key  AutomationKey
}
type AutomationCreationRepository interface {
	CommitAutomationCreation(string, AutomationKey, []RemovedAutomationKey, Audit) error
}

func (s *Store) createAutomationDirect(repo AutomationCreationRepository, actor, hash string, k AutomationKey, days int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := network(&s.data, k.Network); !ok {
		return ErrInvalid
	}
	now := time.Now().UTC()
	k.Expires = now.Add(time.Duration(days) * 24 * time.Hour)
	removed := []RemovedAutomationKey{}
	for h, old := range s.data.AutomationKeys {
		expired := !now.Before(old.Expires)
		if !k.Service {
			expired = expired || (!old.Service && old.IdentityVersion == 0) || (old.Owner == k.Owner && old.IdentityVersion != k.IdentityVersion)
		}
		if expired {
			removed = append(removed, RemovedAutomationKey{h, old})
			continue
		}
		if old.Network == k.Network && strings.EqualFold(old.Name, k.Name) && ((k.Service && old.Service) || (!k.Service && old.Owner == k.Owner)) {
			return ErrConflict
		}
	}
	if len(s.data.AutomationKeys)-len(removed) >= 1000 {
		return ErrFull
	}
	sort.Slice(removed, func(i, j int) bool { return removed[i].Hash < removed[j].Hash })
	action := "automation.create"
	if k.Service {
		action = "service-identity.create"
	}
	a := s.nextAudit(actor, action, k.ID)
	if err := repo.CommitAutomationCreation(hash, k, removed, a); err != nil {
		return err
	}
	if s.data.AutomationKeys == nil {
		s.data.AutomationKeys = map[string]AutomationKey{}
	}
	for _, old := range removed {
		delete(s.data.AutomationKeys, old.Hash)
	}
	s.data.AutomationKeys[hash] = k
	s.appendAudit(a)
	return nil
}

// WorkloadInventoryRepository persists only a single host's changed inventory.
// Observations are never part of this contract.
type WorkloadInventoryRepository interface {
	CommitWorkloadInventory(ExecutionHost, map[string]Workload) error
}
