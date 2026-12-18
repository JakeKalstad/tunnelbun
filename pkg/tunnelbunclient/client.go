// Package tunnelbunclient implements Tunnelbun's portable device enrolment protocol.
package tunnelbunclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

type Request struct{ Name, PublicKey, Endpoint, Network string }
type Challenge struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete,omitempty"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}
type Credentials struct{ ID, Token string }
type Client struct {
	BaseURL string
	HTTP    *http.Client
}

func New(base string) (*Client, error) { return NewWithCA(base, nil) }

// NewWithCA adds an explicitly provisioned private CA without disabling TLS verification.
func NewWithCA(base string, ca []byte) (*Client, error) {
	u, e := url.Parse(base)
	if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || (u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost" || u.Hostname() == "::1"))) {
		return nil, errors.New("HTTPS server URL required")
	}
	httpClient, err := HTTPClient(ca)
	if err != nil {
		return nil, err
	}
	return &Client{strings.TrimRight(base, "/"), httpClient}, nil
}
func (c *Client) post(ctx context.Context, path string, in, out any) (int, error) {
	b, e := json.Marshal(in)
	if e != nil {
		return 0, e
	}
	r, e := http.NewRequestWithContext(ctx, "POST", c.BaseURL+path, bytes.NewReader(b))
	if e != nil {
		return 0, e
	}
	r.Header.Set("Content-Type", "application/json")
	resp, e := c.HTTP.Do(r)
	if e != nil {
		return 0, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return resp.StatusCode, nil
	}
	d := json.NewDecoder(io.LimitReader(resp.Body, 65536))
	e = d.Decode(out)
	if e == nil && d.Decode(new(any)) != io.EOF {
		e = errors.New("trailing response")
	}
	return resp.StatusCode, e
}
func (c *Client) Begin(ctx context.Context, r Request) (Challenge, error) {
	var v Challenge
	status, e := c.post(ctx, "/api/v1/device/start", r, &v)
	if e != nil {
		return v, e
	}
	if status != 200 {
		return v, fmt.Errorf("enrolment HTTP %d", status)
	}
	if len(v.DeviceCode) != 43 || v.UserCode == "" || v.Interval < 5 || v.Interval > 60 || v.ExpiresIn < 1 || v.ExpiresIn > 600 || v.VerificationURI != c.BaseURL+"/activate" {
		return v, errors.New("invalid challenge")
	}
	if v.VerificationURIComplete != "" && v.VerificationURIComplete != v.VerificationURI+"?code="+url.QueryEscape(v.UserCode) {
		return v, errors.New("invalid complete verification URI")
	}
	return v, nil
}
func (c *Client) Wait(ctx context.Context, v Challenge) (Credentials, error) {
	var out Credentials
	ctx, cancel := context.WithTimeout(ctx, time.Duration(v.ExpiresIn)*time.Second)
	defer cancel()
	interval := time.Duration(v.Interval) * time.Second
	for {
		t := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			t.Stop()
			return out, ctx.Err()
		case <-t.C:
		}
		status, e := c.post(ctx, "/api/v1/device/poll", map[string]string{"device_code": v.DeviceCode}, &out)
		if e != nil {
			return out, e
		}
		switch status {
		case 200:
			return out, nil
		case 202:
			continue
		case 429:
			interval += 5 * time.Second
		case 403, 404:
			return out, errors.New("enrolment denied or expired")
		default:
			return out, fmt.Errorf("enrolment HTTP %d", status)
		}
	}
}

// HTTPClient uses the platform trust store, or exclusively the supplied private CA.
func HTTPClient(ca []byte) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	// Static Linux builds cannot rely on cgo/NSS for .local. Ask the system
	// resolver for LAN names, while retaining the original hostname for TLS.
	if runtime.GOOS == "linux" {
		originalDial := tr.DialContext
		tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, e := net.SplitHostPort(address)
			if e == nil && strings.HasSuffix(strings.ToLower(host), ".local") && !strings.HasPrefix(host, "-") {
				lookup, cancel := context.WithTimeout(ctx, 3*time.Second)
				out, err := exec.CommandContext(lookup, "getent", "ahosts", host).Output()
				cancel()
				if err == nil {
					for _, line := range strings.Split(string(out), "\n") {
						fields := strings.Fields(line)
						if len(fields) == 0 {
							continue
						}
						a, e := netip.ParseAddr(fields[0])
						if e != nil || a.IsUnspecified() || a.IsMulticast() {
							continue
						}
						c, e := originalDial(ctx, network, net.JoinHostPort(a.Unmap().String(), port))
						if e == nil {
							return c, nil
						}
					}
				}
			}
			return originalDial(ctx, network, address)
		}
		originalProxy := tr.Proxy
		tr.Proxy = func(r *http.Request) (*url.URL, error) {
			host := r.URL.Hostname()
			if strings.HasSuffix(strings.ToLower(host), ".local") {
				return nil, nil
			}
			if a, e := netip.ParseAddr(host); e == nil && a.IsPrivate() {
				return nil, nil
			}
			if originalProxy == nil {
				return nil, nil
			}
			return originalProxy(r)
		}
	}
	if len(ca) > 0 {
		if len(ca) > 65536 {
			return nil, errors.New("CA bundle too large")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, errors.New("invalid CA certificate PEM")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}
