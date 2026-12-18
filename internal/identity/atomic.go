package identity

import "errors"

// stagedRepository records no durable writes. Only the private staged store
// uses it; its final state is persisted by the cross-domain transaction.
type stagedRepository struct{}

func (stagedRepository) Load() (State, error) {
	return State{}, errors.New("staged identity cannot load")
}
func (stagedRepository) Initialize(State) error {
	return errors.New("staged identity cannot initialize")
}
func (stagedRepository) Commit(State, State) error { return nil }

// AtomicChange applies validated identity mutations to a private store, then
// publishes them only after the supplied durable commit succeeds. Caller must
// acquire any network lock first. Callbacks must not retain the staged store.
func (s *Store) AtomicChange(mutate func(*Store) error, commit func(previous, next State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	staged := &Store{path: s.path, repository: stagedRepository{}, d: cloneData(s.d), key: s.key}
	if err := mutate(staged); err != nil {
		return err
	}
	if err := commit(s.d, staged.d); err != nil {
		return err
	}
	if len(staged.d.Audit) > 1000 {
		staged.d.Audit = append([]Event(nil), staged.d.Audit[len(staged.d.Audit)-1000:]...)
	}
	s.d = staged.d
	s.key = staged.key
	return nil
}
