// Package mobilepush sends generic, encrypted Web Push notifications.
// A browser vendor's push service is an external processor of delivery metadata.
package mobilepush

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	webpush "github.com/SherClockHolmes/webpush-go"
	"tunnelbun/internal/core"
)

func allowedHost(host string) bool {
	switch host {
	case "fcm.googleapis.com", "updates.push.services.mozilla.com", "web.push.apple.com":
		return true
	}
	return false
}

func Validate(s core.PushSubscription) error {
	u, err := url.Parse(s.Endpoint)
	if err != nil || len(s.Endpoint) > 3000 || u.Scheme != "https" || u.User != nil || u.Host != u.Hostname() || !allowedHost(u.Hostname()) || u.Path == "" || u.Path == "/" || u.Fragment != "" || u.Opaque != "" {
		return errors.New("unsupported browser push endpoint")
	}
	auth, err := base64.RawURLEncoding.Strict().DecodeString(s.Keys.Auth)
	if err != nil || len(auth) != 16 {
		return errors.New("invalid push auth key")
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(s.Keys.P256dh)
	if err != nil || len(key) != 65 {
		return errors.New("invalid push public key")
	}
	if _, err = ecdh.P256().NewPublicKey(key); err != nil {
		return errors.New("invalid push public key")
	}
	return nil
}

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	// Reject special-use and shared networks, including IPv4-mapped entries.
	for _, raw := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16"} {
		if netip.MustParsePrefix(raw).Contains(ip) {
			return false
		}
	}
	return true
}

func client() *http.Client {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil || !allowedHost(host) || port != "443" {
				return nil, errors.New("push host refused")
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				return nil, errors.New("push DNS lookup failed")
			}
			for _, ip := range ips {
				if !publicIP(ip) {
					return nil, errors.New("non-public push address refused")
				}
			}
			for _, ip := range ips {
				if conn, e := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port)); e == nil {
					return conn, nil
				}
			}
			return nil, errors.New("push connection failed")
		},
		TLSHandshakeTimeout: 4 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
		MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type Sender struct {
	Private, Public, Contact string
	HTTP                     webpush.HTTPClient
}

func New(private, public, contact string) (*Sender, error) {
	contact = strings.TrimSpace(contact)
	if contact == "" || strings.ContainsAny(contact, "\r\n ") || !strings.Contains(contact, "@") || strings.HasPrefix(contact, "mailto:") {
		return nil, errors.New("TUNNELBUN_PUSH_CONTACT requires an email address")
	}
	return &Sender{private, public, contact, client()}, nil
}

func (s *Sender) Send(ctx context.Context, reg core.PushRegistration) (int, error) {
	if err := Validate(reg.Subscription); err != nil {
		return 0, err
	}
	sub := &webpush.Subscription{Endpoint: reg.Subscription.Endpoint, Keys: webpush.Keys{Auth: reg.Subscription.Keys.Auth, P256dh: reg.Subscription.Keys.P256dh}}
	// Generic constant payload: no device ID, sender, room ID or message content.
	resp, err := webpush.SendNotificationWithContext(ctx, []byte("activity"), sub, &webpush.Options{
		HTTPClient: s.HTTP, Subscriber: s.Contact, VAPIDPublicKey: s.Public, VAPIDPrivateKey: s.Private, TTL: 300, Topic: "tunnelbun-activity", Urgency: webpush.UrgencyNormal,
	})
	if err != nil {
		return 0, errors.New("push delivery failed")
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}
