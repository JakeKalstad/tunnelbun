// Package localtls provides a persistent, private LAN CA and a short-lived server certificate.
package localtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"tunnelbun/internal/core"
)

var localName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.local$`)

// Origin accepts a single-label mDNS host or a private IPv4 or IPv6 ULA address. The issuer
// is explicit and stable: never derive it from a request Host header or DHCP.
func Origin(host, port string) (string, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	a, err := netip.ParseAddr(host)
	if !localName.MatchString(host) && !(err == nil && !a.Is4In6() && a.Zone() == "" && a.IsPrivate()) {
		return "", errors.New("LAN_HOST must be a hostname.local, private IPv4 or IPv6 ULA address")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", errors.New("invalid LAN_PORT")
	}
	if p == 443 {
		if a.Is6() {
			return "https://[" + host + "]", nil
		}
		return "https://" + host, nil
	}
	return "https://" + net.JoinHostPort(host, strconv.Itoa(p)), nil
}

type rootDisk struct{ Certificate, Key []byte }
type Authority struct {
	mu          sync.Mutex
	root        *x509.Certificate
	key         *ecdsa.PrivateKey
	host        string
	leaf        *tls.Certificate
	renew       time.Time
	PEM         []byte
	Fingerprint string
}

func serial() (*big.Int, error) {
	n, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e == nil && n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n, e
}

// Open creates the CA once and never silently replaces a damaged or expired CA.
// Run only one controller against a state directory, as with the registry.
func Open(dir, origin string) (*Authority, error) {
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, errors.New("invalid local TLS origin")
	}
	if e = os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	info, e := os.Lstat(dir)
	if e != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("TLS directory must be private (0700)")
	}
	path := filepath.Join(dir, "authority.json")
	var d rootDisk
	fi, e := os.Lstat(path)
	switch {
	case errors.Is(e, os.ErrNotExist):
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return nil, e
		}
		n, e := serial()
		if e != nil {
			return nil, e
		}
		now := time.Now()
		root := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: "Tunnelbun local root CA"}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		d.Certificate, e = x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
		if e != nil {
			return nil, e
		}
		d.Key, e = x509.MarshalECPrivateKey(key)
		if e != nil {
			return nil, e
		}
		if e = core.Save(path, d); e != nil {
			return nil, e
		}
	case e != nil:
		return nil, e
	default:
		if !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 {
			return nil, errors.New("CA state must be a private regular file")
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return nil, e
		}
		if e = json.Unmarshal(b, &d); e != nil {
			return nil, e
		}
	}
	root, e := x509.ParseCertificate(d.Certificate)
	if e != nil {
		return nil, e
	}
	key, e := x509.ParseECPrivateKey(d.Key)
	if e != nil {
		return nil, e
	}
	pub, ok := root.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) || !root.IsCA || root.CheckSignatureFrom(root) != nil || time.Now().Before(root.NotBefore) || time.Until(root.NotAfter) < 24*time.Hour {
		return nil, errors.New("invalid or expiring local CA; explicit CA replacement required")
	}
	sum := sha256.Sum256(root.Raw)
	a := &Authority{root: root, key: key, host: u.Hostname(), PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), Fingerprint: hex.EncodeToString(sum[:])}
	// Publish only the public certificate, atomically, never the signing key.
	f, e := os.CreateTemp(dir, ".ca-")
	if e != nil {
		return nil, e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(a.PEM); e != nil {
		f.Close()
		return nil, e
	}
	if e = f.Close(); e != nil {
		return nil, e
	}
	if e = os.Rename(f.Name(), filepath.Join(dir, "ca.crt")); e != nil {
		return nil, e
	}
	if _, e = a.GetCertificate(nil); e != nil {
		return nil, e
	}
	return a, nil
}
func (a *Authority) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if a.leaf != nil && now.Before(a.renew) {
		return a.leaf, nil
	}
	if now.After(a.root.NotAfter.Add(-24 * time.Hour)) {
		return nil, errors.New("local CA expires soon")
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return nil, e
	}
	n, e := serial()
	if e != nil {
		return nil, e
	}
	leaf := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: a.host}, NotBefore: now.Add(-5 * time.Minute), NotAfter: minTime(now.AddDate(0, 0, 90), a.root.NotAfter), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if ip := net.ParseIP(a.host); ip != nil {
		leaf.IPAddresses = []net.IP{ip}
	} else {
		leaf.DNSNames = []string{a.host}
	}
	der, e := x509.CreateCertificate(rand.Reader, leaf, a.root, &key.PublicKey, a.key)
	if e != nil {
		return nil, e
	}
	a.leaf = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	a.renew = leaf.NotAfter.Add(-24 * time.Hour)
	return a.leaf, nil
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
func (a *Authority) Config() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: a.GetCertificate}
}
func (a *Authority) String() string {
	return fmt.Sprintf("local CA SHA256 fingerprint: %s", a.Fingerprint)
}
