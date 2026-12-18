package core

// AtomicAccessChange holds the network lock before taking the identity lock.
// The callback must synchronously commit both domains using prepare; it must
// not call methods on the live network store. Treat returned states as read-only;
// an unchanged network state aliases the live store under the held lock.
// Publish only after SQL commit.
func (s *Store) AtomicAccessChange(commit func(prepare func(func(string, string) bool) (Data, Data)) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var next Data
	prepared := false
	changed := false
	err := commit(func(allowed func(string, string) bool) (Data, Data) {
		next = s.data
		changed = accessNeedsReconciliation(&s.data, allowed)
		if changed {
			next = clone(s.data)
			reconcileAccessData(&next, allowed)
		}
		prepared = true
		return s.data, next
	})
	if err != nil {
		return err
	}
	if !prepared {
		return ErrInvalid
	}
	if changed {
		s.publishData(next)
	}
	return nil
}

// publishData requires the store lock. Keep volatile observations separate.
func (s *Store) publishData(d Data) {
	for net, old := range s.data.Gateways {
		if d.Gateways[net] != old {
			delete(s.discovery, old.NodeID)
		}
	}
	for id := range s.health {
		if n, ok := d.Nodes[id]; !ok || n.Revoked {
			delete(s.health, id)
		}
	}
	if len(d.Audit) > 2000 {
		d.Audit = append([]Audit(nil), d.Audit[len(d.Audit)-2000:]...)
	}
	s.data = d
	s.peerIndex = nil
	for id := range s.hostObservations {
		if h, ok := d.ExecutionHosts[id]; !ok || h.Revoked {
			delete(s.hostObservations, id)
		}
	}
	for id := range s.nodeSeen {
		if n, ok := d.Nodes[id]; !ok || n.Revoked {
			delete(s.nodeSeen, id)
		}
	}
}

// AtomicNetworkRetirement validates retirement before touching identity state.
// The callback must commit both domains synchronously, with the network lock held.
func (s *Store) AtomicNetworkRetirement(id, actor string, commit func(Data, Data) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := clone(s.data)
	if err := retireNetworkData(&next, id, actor); err != nil {
		return err
	}
	if err := commit(s.data, next); err != nil {
		return err
	}
	s.publishData(next)
	return nil
}
