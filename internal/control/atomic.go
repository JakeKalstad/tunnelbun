package control

import (
	"tunnelbun/internal/core"
	"tunnelbun/internal/identity"
)

// changeIdentityAccess commits permission changes with credential revocation.
// A nil coordinator is supported only for explicit file-backed test fixtures;
// the production controller always supplies its claimed SQL repositories.
func (s *Server) changeIdentityAccess(mutate func(*identity.Store) error) error {
	if s.settings.CommitDomains == nil {
		if err := mutate(s.idp.Store); err != nil {
			return err
		}
		return s.reconcileAccess()
	}
	return s.store.AtomicAccessChange(func(prepare func(func(string, string) bool) (core.Data, core.Data)) error {
		return s.idp.Store.AtomicChange(mutate, func(old, next identity.State) error {
			before, after := prepare(func(owner, network string) bool {
				u, ok := next.Users[owner]
				return ok && allowed(u, network)
			})
			return s.settings.CommitDomains(before, after, old, next)
		})
	})
}

// retireNetwork commits removal of the network and its identity access group
// together. The HTTP caller serializes onboarding and access operations.
func (s *Server) retireNetwork(id, actor string) error {
	if s.settings.CommitDomains == nil {
		// Explicit file-backed fixtures only; production requires a coordinator.
		if err := s.store.DeleteNetwork(id, actor); err != nil {
			return err
		}
		return s.idp.Store.RetireNetwork(actor, id)
	}
	return s.store.AtomicNetworkRetirement(id, actor, func(before, after core.Data) error {
		return s.idp.Store.AtomicChange(func(st *identity.Store) error { return st.RetireNetwork(actor, id) }, func(old, next identity.State) error {
			return s.settings.CommitDomains(before, after, old, next)
		})
	})
}
