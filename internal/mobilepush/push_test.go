package mobilepush

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	webpush "github.com/SherClockHolmes/webpush-go"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"tunnelbun/internal/core"
)

type mockHTTP func(*http.Request) (*http.Response, error)

func (f mockHTTP) Do(r *http.Request) (*http.Response, error) { return f(r) }
func validSub(t *testing.T) core.PushSubscription {
	t.Helper()
	key, e := ecdh.P256().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	s := core.PushSubscription{Endpoint: "https://fcm.googleapis.com/fcm/send/example"}
	s.Keys.Auth = base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	s.Keys.P256dh = base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	return s
}
func TestPushValidationAndEncryptedGenericPayload(t *testing.T) {
	s := validSub(t)
	if err := Validate(s); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"http://fcm.googleapis.com/fcm/send/x", "https://fcm.googleapis.com.attacker.example/x", "https://fcm.googleapis.com@127.0.0.1/x", "https://fcm.googleapis.com:8443/x", "https://127.0.0.1/x"} {
		x := s
		x.Endpoint = bad
		if Validate(x) == nil {
			t.Fatal("accepted", bad)
		}
	}
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.169.254", "::1", "fc00::1", "::ffff:192.168.1.1"} {
		if publicIP(netip.MustParseAddr(ip)) {
			t.Fatal("allowed", ip)
		}
	}
	private, public, e := webpush.GenerateVAPIDKeys()
	if e != nil {
		t.Fatal(e)
	}
	sender, e := New(private, public, "admin@example.com")
	if e != nil {
		t.Fatal(e)
	}
	sender.HTTP = mockHTTP(func(r *http.Request) (*http.Response, error) {
		raw, e := io.ReadAll(r.Body)
		if e != nil {
			t.Fatal(e)
		}
		if bytes.Contains(raw, []byte("activity")) || r.Header.Get("Content-Encoding") != "aes128gcm" || !strings.HasPrefix(r.Header.Get("Authorization"), "vapid ") {
			t.Fatal("unencrypted/unauthenticated push")
		}
		return &http.Response{StatusCode: 201, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	status, e := sender.Send(context.Background(), core.PushRegistration{Device: "device", OwnerID: "user", Subscription: s})
	if e != nil || status != 201 {
		t.Fatal(status, e)
	}
}
