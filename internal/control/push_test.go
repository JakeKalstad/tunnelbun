package control

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	webpush "github.com/SherClockHolmes/webpush-go"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"tunnelbun/internal/core"
	"tunnelbun/internal/mobilepush"
)

type testPushRepo struct {
	mu   sync.Mutex
	regs []core.PushRegistration
}

func (r *testPushRepo) Register(_ context.Context, v core.PushRegistration) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.regs = append(r.regs, v)
	return nil
}
func (r *testPushRepo) List(_ context.Context, device string) ([]core.PushRegistration, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []core.PushRegistration
	for _, v := range r.regs {
		if v.Device == device {
			out = append(out, v)
		}
	}
	return out, nil
}
func (r *testPushRepo) Remove(_ context.Context, device, owner, endpoint string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, v := range r.regs {
		if v.Device == device && v.OwnerID == owner && v.Subscription.Endpoint == endpoint {
			r.regs = append(r.regs[:i], r.regs[i+1:]...)
			break
		}
	}
	return nil
}

type capturePush chan string

func (c capturePush) Do(r *http.Request) (*http.Response, error) {
	select {
	case c <- r.URL.String():
	default:
	}
	return &http.Response{StatusCode: 201, Body: io.NopCloser(strings.NewReader(""))}, nil
}
func testPush(t *testing.T) (*testPushRepo, *mobilepush.Sender, capturePush, core.PushSubscription) {
	t.Helper()
	private, public, e := webpush.GenerateVAPIDKeys()
	if e != nil {
		t.Fatal(e)
	}
	sender, e := mobilepush.New(private, public, "admin@example.com")
	if e != nil {
		t.Fatal(e)
	}
	sink := make(capturePush, 8)
	sender.HTTP = sink
	key, e := ecdh.P256().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	sub := core.PushSubscription{Endpoint: "https://fcm.googleapis.com/fcm/send/test-subscription"}
	sub.Keys.P256dh = base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	sub.Keys.Auth = base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	return &testPushRepo{}, sender, sink, sub
}
