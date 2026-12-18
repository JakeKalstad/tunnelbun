package core

// Registry is the storage boundary for one complete registry snapshot. A Save
// must not report success until the replacement is committed. Implementations
// must reject missing authoritative snapshots rather than bootstrap over them.
type Registry interface {
	Load() ([]byte, error)
	Save(any) error
}

type FileRegistry string

func (p FileRegistry) Load() ([]byte, error) { return ReadPrivateState(string(p)) }
func (p FileRegistry) Save(v any) error      { return Save(string(p), v) }
