package core

import "context"

// PushSubscription contains a browser capability URL and encryption keys.
// Never put these values in logs, audit records or HTML.
type PushSubscription struct {
	Endpoint string `json:"endpoint"`
	Keys     struct {
		Auth   string `json:"auth"`
		P256dh string `json:"p256dh"`
	} `json:"keys"`
}
type PushRegistration struct {
	Device, OwnerID string
	Subscription    PushSubscription
}
type PushRepository interface {
	Register(context.Context, PushRegistration) error
	Remove(context.Context, string, string, string) error
	List(context.Context, string) ([]PushRegistration, error)
}
