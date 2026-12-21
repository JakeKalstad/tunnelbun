package core

import (
	"context"
	"time"
)

// Inbox messages are distinct from live RTC traffic. The controller can read
// their contents; clients explicitly acknowledge receipt by deleting them.
type InboxMessage struct {
	ID, Device, Sender, SenderDevice, Text string
	Created                                time.Time
}

type InboxRepository interface {
	Send(context.Context, InboxMessage) error
	List(context.Context, string) ([]InboxMessage, error)
	Count(context.Context, string) (int, error)
	Delete(context.Context, string, string) error
}

// InboxDevice authenticates a managed agent without exposing credential hashes
// or turning an inbox poll into a WireGuard health observation.
func (s *Store) InboxDevice(id, token string) (Node, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.data.Nodes[id]
	if !ok || n.Revoked || n.Static || token == "" || n.TokenHash != Hash(token) {
		return Node{}, false
	}
	n.TokenHash = ""
	return n, true
}
