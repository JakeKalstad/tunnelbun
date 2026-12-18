package core

import "encoding/json"

// StateRepository is a typed persistence boundary shared by the domain stores.
// Load returns os.ErrNotExist only for a genuinely uninitialized installation.
// Initialize creates state. Commit atomically applies differences from previous
// to next. On error, no partial writes may be published. Arguments are read-only;
// implementations must not retain mutable aliases. The caller serializes domain
// mutations; this is not a multi-controller API.
// Relational implementations can persist changed entities without encoding a
// snapshot. File-backed adapters remain for explicit development/test fixtures.
type StateRepository[T any] interface {
	Load() (T, error)
	Initialize(T) error
	Commit(previous, next T) error
}

type registryAdapter[T any] struct{ registry Registry }

// AdaptRegistry supports explicit file-backed fixtures. Controller startup uses
// typed relational repositories exclusively.
func AdaptRegistry[T any](r Registry) StateRepository[T] {
	return registryAdapter[T]{r}
}

func (r registryAdapter[T]) Load() (T, error) {
	var v T
	b, err := r.registry.Load()
	if err != nil {
		return v, err
	}
	err = json.Unmarshal(b, &v)
	return v, err
}
func (r registryAdapter[T]) Initialize(v T) error   { return r.registry.Save(v) }
func (r registryAdapter[T]) Commit(_, next T) error { return r.registry.Save(next) }
