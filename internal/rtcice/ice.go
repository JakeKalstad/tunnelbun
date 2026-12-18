// Package rtcice configures a local, authenticated coturn relay. The TURN wire
// protocol is implemented by coturn, not by the HTTP control plane.
package rtcice

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // coturn TURN REST credential protocol requires HMAC-SHA1.
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"
)

type Config struct {
	Address string `json:"address"`
	Secret  string `json:"secret"`
}
type Server struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
}

func (c Config) Validate() error {
	ip, err := netip.ParseAddr(c.Address)
	if err != nil || !ip.Is4() || !ip.IsPrivate() {
		return errors.New("TURN address must be a private IPv4 address on the local host")
	}
	raw, err := hex.DecodeString(c.Secret)
	if err != nil || len(raw) != 32 {
		return errors.New("TURN secret must be 32 random bytes encoded as 64 hexadecimal characters")
	}
	return nil
}
func Load(path string) (*Config, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 4096 {
		return nil, errors.New("TURN configuration must be a private regular file (0600, at most 4096 bytes)")
	}
	d := json.NewDecoder(io.LimitReader(f, 4097))
	d.DisallowUnknownFields()
	var c Config
	if e = d.Decode(&c); e != nil {
		return nil, errors.New("invalid TURN configuration JSON")
	}
	if e = d.Decode(new(any)); e != io.EOF {
		return nil, errors.New("unexpected TURN configuration content")
	}
	if e = c.Validate(); e != nil {
		return nil, e
	}
	return &c, nil
}
func (c Config) Endpoint() string { return net.JoinHostPort(c.Address, "3478") }

// Credentials use a stable, pseudonymous participant identifier and a fixed
// room deadline. Repeated joins cannot extend the deadline or create new quotas.
func (c Config) Servers(participant string, expiry time.Time) []Server {
	username := strconv.FormatInt(expiry.Unix(), 10) + ":" + participant
	mac := hmac.New(sha1.New, []byte(c.Secret))
	mac.Write([]byte(username))
	endpoint := c.Endpoint()
	return []Server{{URLs: []string{"stun:" + endpoint}}, {URLs: []string{"turn:" + endpoint + "?transport=udp", "turn:" + endpoint + "?transport=tcp"}, Username: username, Credential: base64.StdEncoding.EncodeToString(mac.Sum(nil))}}
}

// Probe checks STUN binding only. TURN allocation/media must be tested using ICE.
func (c Config) Probe(ctx context.Context) error {
	d := net.Dialer{}
	conn, e := d.DialContext(ctx, "udp4", c.Endpoint())
	if e != nil {
		return e
	}
	defer conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	if t, ok := ctx.Deadline(); ok && t.Before(deadline) {
		deadline = t
	}
	if e = conn.SetDeadline(deadline); e != nil {
		return e
	}
	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req, 1)
	binary.BigEndian.PutUint32(req[4:], 0x2112a442)
	if _, e = rand.Read(req[8:]); e != nil {
		return e
	}
	if _, e = conn.Write(req); e != nil {
		return e
	}
	buf := make([]byte, 2048)
	n, e := conn.Read(buf)
	if e != nil {
		return e
	}
	buf = buf[:n]
	if n < 20 || binary.BigEndian.Uint16(buf) != 0x0101 || !bytes.Equal(buf[4:20], req[4:20]) || int(binary.BigEndian.Uint16(buf[2:])) != n-20 || (n-20)%4 != 0 {
		return errors.New("invalid STUN binding response")
	}
	for pos := 20; pos+4 <= n; {
		typ := binary.BigEndian.Uint16(buf[pos:])
		l := int(binary.BigEndian.Uint16(buf[pos+2:]))
		start := pos + 4
		if start+l > n {
			return errors.New("invalid STUN attribute length")
		}
		if (typ == 0x0020 || typ == 0x0001) && l == 8 && buf[start+1] == 1 {
			return nil
		}
		pos = start + ((l + 3) &^ 3)
	}
	return fmt.Errorf("STUN response has no IPv4 mapped address")
}
