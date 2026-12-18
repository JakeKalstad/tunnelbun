package rtcice

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCredentials(t *testing.T) {
	c := Config{Address: "10.203.2.1", Secret: strings.Repeat("ab", 32)}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	expires := time.Unix(1800000000, 0)
	a := c.Servers("member", expires)
	if len(a) != 2 || a[0].URLs[0] != "stun:10.203.2.1:3478" || a[1].Username != "1800000000:member" || len(a[1].URLs) != 2 {
		t.Fatal(a)
	}
	h := hmac.New(sha1.New, []byte(c.Secret))
	h.Write([]byte(a[1].Username))
	if a[1].Credential != base64.StdEncoding.EncodeToString(h.Sum(nil)) {
		t.Fatal("bad HMAC")
	}
	if a[1].Credential == c.Servers("other", expires)[1].Credential {
		t.Fatal("credentials reused")
	}
	for _, ip := range []string{"127.0.0.1", "8.8.8.8", "::1", "0.0.0.0", "example.com"} {
		bad := c
		bad.Address = ip
		if bad.Validate() == nil {
			t.Fatal("accepted", ip)
		}
	}
}
func TestLoadPrivateConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "turn.json")
	data := []byte(`{"address":"10.203.2.1","secret":"` + strings.Repeat("ab", 32) + `"}`)
	if e := os.WriteFile(path, data, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := Load(path); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := Load(path); e == nil {
		t.Fatal("insecure file accepted")
	}
}
