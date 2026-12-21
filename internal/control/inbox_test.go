package control

import (
	"context"
	"sync"
	"testing"

	"tunnelbun/internal/core"
)

type testInbox struct {
	mu       sync.Mutex
	messages []core.InboxMessage
}

func (m *testInbox) Send(_ context.Context, msg core.InboxMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.messages = append(m.messages, msg)
	return nil
}
func (m *testInbox) List(_ context.Context, device string) ([]core.InboxMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []core.InboxMessage{}
	for _, v := range m.messages {
		if v.Device == device {
			out = append(out, v)
		}
	}
	return out, nil
}
func (m *testInbox) Count(ctx context.Context, device string) (int, error) {
	v, e := m.List(ctx, device)
	return len(v), e
}
func (m *testInbox) Delete(_ context.Context, device, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, v := range m.messages {
		if v.Device == device && v.ID == id {
			m.messages = append(m.messages[:i], m.messages[i+1:]...)
			break
		}
	}
	return nil
}
func TestValidInboxText(t *testing.T) {
	if !validInboxText("Hello\nworld") || validInboxText("") || validInboxText("bad\x1b") {
		t.Fatal("inbox validation")
	}
}
