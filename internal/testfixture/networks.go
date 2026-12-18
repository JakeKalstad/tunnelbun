// Package testfixture contains explicit network fixtures used only by tests.
package testfixture

import (
	"errors"
	"os"

	"tunnelbun/internal/core"
)

func OpenNetworks(path string) (*core.Store, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if err := core.Save(path, core.Data{
			Networks: []core.Network{
				{ID: "kubernetes", Name: "Kubernetes", Prefix: "10.203.1.0/24", Prefix6: "fd01::/64"},
				{ID: "home", Name: "Home", Prefix: "10.203.2.0/24", Prefix6: "fd02::/64"},
				{ID: "p2p", Name: "P2P", Prefix: "10.203.3.0/24", Prefix6: "fd03::/64"},
			},
			Nodes: map[string]core.Node{}, Invites: map[string]core.Invite{},
		}); err != nil {
			return nil, err
		}
	}
	return core.Open(path)
}
