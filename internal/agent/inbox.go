package agent

import (
	"context"
	"tunnelbun/internal/core"
)

func DeviceInbox(ctx context.Context, s State) ([]core.InboxMessage, error) {
	cl, err := controllerHTTP(s)
	if err != nil {
		return nil, err
	}
	defer cl.CloseIdleConnections()
	var out []core.InboxMessage
	_, err = request(ctx, cl, "GET", s.Server+"/api/v1/nodes/"+s.ID+"/inbox", s.Token, nil, &out)
	return out, err
}
func AcknowledgeInbox(ctx context.Context, s State, id string) error {
	cl, err := controllerHTTP(s)
	if err != nil {
		return err
	}
	defer cl.CloseIdleConnections()
	_, err = request(ctx, cl, "POST", s.Server+"/api/v1/nodes/"+s.ID+"/inbox", s.Token, struct{ ID string }{id}, nil)
	return err
}
