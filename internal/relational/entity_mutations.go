package relational

import (
	"context"
	"crypto/subtle"
	"errors"
	"time"
	"tunnelbun/internal/core"
	"tunnelbun/internal/identity"
)

var _ core.DeviceRevocationRepository = (*NetworkRepository)(nil)
var _ identity.FactorRepository = (*IdentityRepository)(nil)

func (r *NetworkRepository) CommitDeviceRevocation(n core.Node, gateway bool, a core.Audit) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := WithinTx(ctx, r.db, r.dialect, func(s *Store) error {
		if err := s.checkOwner(ctx, r.owner); err != nil {
			return err
		}
		if gateway {
			if err := s.affected(ctx, "DELETE FROM network_gateways WHERE network_id=? AND node_id=?", n.Network, n.ID); err != nil {
				return err
			}
		}
		if err := s.affected(ctx, "UPDATE devices SET revoked=true,token_hash='' WHERE id=? AND network_id=? AND revoked=? AND token_hash=?", n.ID, n.Network, n.Revoked, n.TokenHash); err != nil {
			return err
		}
		return s.AppendAudit(ctx, Audit{Source: "network", Sequence: int64(a.Sequence), At: a.At, Actor: a.Actor, Action: a.Action, Target: a.Target})
	})
	return checkCommitOutcome(err, r.onUnknownCommit)
}

func (r *IdentityRepository) CommitFactor(u identity.User, step int64, hash string, a identity.Event) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := WithinTx(ctx, r.db, r.dialect, func(s *Store) error {
		if err := s.checkOwner(ctx, r.owner); err != nil {
			return err
		}
		// Check the exact current user and credential version, not just the code.
		if err := s.affected(ctx, "UPDATE users SET version=version WHERE id=? AND version=? AND disabled=false AND password_hash<>''", u.ID, u.Version); err != nil {
			return err
		}
		storedSecret := u.MFASecret
		if r.credentials != nil {
			if err := s.db.QueryRowContext(ctx, s.query("SELECT secret FROM mfa_credentials WHERE user_id=? AND last_step=?"), u.ID, u.MFALast).Scan(&storedSecret); err != nil {
				return err
			}
			plain, err := r.credentials.open("mfa", u.ID, []byte(storedSecret))
			if err != nil {
				return err
			}
			if subtle.ConstantTimeCompare(plain, []byte(u.MFASecret)) != 1 {
				return errors.New("stale MFA credential")
			}
		}
		if hash != "" {
			if err := s.affected(ctx, "DELETE FROM recovery_codes WHERE user_id=? AND code_hash=? AND EXISTS (SELECT 1 FROM mfa_credentials WHERE user_id=? AND secret=? AND last_step=?)", u.ID, hash, u.ID, storedSecret, u.MFALast); err != nil {
				return err
			}
		} else {
			if err := s.affected(ctx, "UPDATE mfa_credentials SET last_step=? WHERE user_id=? AND secret=? AND last_step=? AND last_step<?", step, u.ID, storedSecret, u.MFALast, step); err != nil {
				return err
			}
		}
		return s.AppendAudit(ctx, Audit{Source: "identity", Sequence: int64(a.Sequence), At: a.At, Actor: a.Actor, Action: a.Action, Target: a.Target})
	})
	return checkCommitOutcome(err, r.onUnknownCommit)
}

var _ core.DeviceEnrollmentRepository = (*NetworkRepository)(nil)
var _ core.DeviceEndpointRepository = (*NetworkRepository)(nil)
var _ core.AutomationRevocationRepository = (*NetworkRepository)(nil)
var _ core.WorkloadDesiredRepository = (*NetworkRepository)(nil)

func (r *NetworkRepository) targeted(a core.Audit, f func(context.Context, *Store) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := WithinTx(ctx, r.db, r.dialect, func(s *Store) error {
		if err := s.checkOwner(ctx, r.owner); err != nil {
			return err
		}
		if err := f(ctx, s); err != nil {
			return err
		}
		return s.AppendAudit(ctx, Audit{Source: "network", Sequence: int64(a.Sequence), At: a.At, Actor: a.Actor, Action: a.Action, Target: a.Target})
	})
	return checkCommitOutcome(err, r.onUnknownCommit)
}
func (r *NetworkRepository) CommitDeviceEnrollment(n core.Node, prefix6, hash string, inv core.Invite, a core.Audit) error {
	return r.targeted(a, func(ctx context.Context, s *Store) error {
		if hash != "" {
			if err := s.affected(ctx, "DELETE FROM network_invites WHERE token_hash=? AND network_id=? AND owner=? AND expires=?", hash, inv.Network, inv.Owner, date(inv.Expires)); err != nil {
				return err
			}
		}
		return s.InsertDevice(ctx, Device{ID: n.ID, NetworkID: n.Network, Name: n.Name, PublicKey: n.PublicKey, Endpoint: n.Endpoint, IP: n.IP, IP6: core.OverlayIPv6(prefix6, n.IP), TokenHash: n.TokenHash, Owner: n.Owner, Created: n.Created, Revoked: n.Revoked, Static: n.Static})
	})
}
func (r *NetworkRepository) CommitDeviceEndpoint(n core.Node, endpoint string, a core.Audit) error {
	return r.targeted(a, func(ctx context.Context, s *Store) error {
		return s.affected(ctx, "UPDATE devices SET endpoint=? WHERE id=? AND network_id=? AND endpoint=? AND revoked=false AND static=false AND token_hash=?", endpoint, n.ID, n.Network, n.Endpoint, n.TokenHash)
	})
}
func (r *NetworkRepository) CommitAutomationRevocation(hash string, k core.AutomationKey, a core.Audit) error {
	return r.targeted(a, func(ctx context.Context, s *Store) error {
		return deleteAutomationRow(ctx, s, hash, k)
	})
}
func (r *NetworkRepository) CommitWorkloadDesired(id string, w core.Workload, desired string, a core.Audit) error {
	return r.targeted(a, func(ctx context.Context, s *Store) error {
		return s.affected(ctx, "UPDATE execution_workloads SET desired_state=?,revision=revision+1 WHERE host_id=? AND name=? AND deployment_id=? AND revision=? AND desired_state=? AND EXISTS (SELECT 1 FROM execution_hosts WHERE id=? AND revoked=false)", desired, id, w.Name, w.Generation, w.Revision, w.Desired, id)
	})
}

var _ core.AutomationCreationRepository = (*NetworkRepository)(nil)
var _ core.WorkloadInventoryRepository = (*NetworkRepository)(nil)

func deleteAutomationRow(ctx context.Context, s *Store, hash string, k core.AutomationKey) error {
	return s.affected(ctx, "DELETE FROM automation_keys WHERE token_hash=? AND id=? AND network_id=? AND owner=? AND service=? AND identity_version=? AND expires=?", hash, k.ID, k.Network, k.Owner, k.Service, k.IdentityVersion, date(k.Expires))
}
func (r *NetworkRepository) CommitAutomationCreation(hash string, k core.AutomationKey, removed []core.RemovedAutomationKey, a core.Audit) error {
	return r.targeted(a, func(ctx context.Context, s *Store) error {
		for _, old := range removed {
			if err := deleteAutomationRow(ctx, s, old.Hash, old.Key); err != nil {
				return err
			}
		}
		return s.InsertAutomationKey(ctx, AutomationKey{TokenHash: hash, ID: k.ID, Name: k.Name, Owner: k.Owner, NetworkID: k.Network, Scope: k.Scope, Expires: k.Expires, IdentityVersion: int64(k.IdentityVersion), Service: k.Service})
	})
}
func (r *NetworkRepository) CommitWorkloadInventory(h core.ExecutionHost, next map[string]core.Workload) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := WithinTx(ctx, r.db, r.dialect, func(s *Store) error {
		if err := s.checkOwner(ctx, r.owner); err != nil {
			return err
		}
		if err := s.affected(ctx, "UPDATE execution_hosts SET id=id WHERE id=? AND token_hash=? AND revoked=false", h.ID, h.TokenHash); err != nil {
			return err
		}
		for name, old := range h.Workloads {
			w, ok := next[name]
			if !ok || w.Generation != old.Generation {
				if err := s.DeleteWorkload(ctx, Workload{HostID: h.ID, Name: name, DeploymentID: old.Generation, Revision: int64(old.Revision)}); err != nil {
					return err
				}
			}
		}
		for name, w := range next {
			old, ok := h.Workloads[name]
			if !ok || old.Generation != w.Generation {
				if err := s.InsertWorkload(ctx, Workload{HostID: h.ID, Name: name, DeploymentID: w.Generation, DesiredState: w.Desired, Revision: int64(w.Revision)}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return checkCommitOutcome(err, r.onUnknownCommit)
}

var _ core.AutomationAuditRepository = (*NetworkRepository)(nil)

func (r *NetworkRepository) CommitAutomationAudit(a core.Audit) error {
	return r.targeted(a, func(context.Context, *Store) error { return nil })
}
