package agent

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"tunnelbun/internal/core"
	"tunnelbun/internal/testfixture"
)

func key(i byte) string { b := make([]byte, 32); b[0] = i; return base64.StdEncoding.EncodeToString(b) }
func TestConfigValidation(t *testing.T) {
	s := State{PublicKey: key(1), PrivateKey: key(2), Port: 51820}
	c := core.Config{Network: "home", Prefix: "10.203.2.0/24", IP: "10.203.2.1", Peers: []core.Peer{{PublicKey: key(3), IP: "10.203.2.2", Endpoint: "192.0.2.1:51820"}}}
	if e := ValidateConfig(s, c); e != nil {
		t.Fatal(e)
	}
	b := string(render(s, c))
	if !strings.Contains(b, "AllowedIPs = 10.203.2.2/32") || !strings.Contains(b, "PersistentKeepalive = 25") {
		t.Fatal("bad configuration")
	}
	c.Peers[0].IP = "10.203.3.2"
	if ValidateConfig(s, c) == nil {
		t.Fatal("cross-network peer accepted")
	}
	c.Peers[0].IP = "10.203.2.1"
	if ValidateConfig(s, c) == nil {
		t.Fatal("duplicate IP accepted")
	}
}
func TestServerValidation(t *testing.T) {
	for _, s := range []string{"http://example.com", "https://example.com/foo", "https://user@example.com"} {
		if validServer(s) {
			t.Fatal(s)
		}
	}
	if !validServer("https://vpn.example.com") || !validServer("http://127.0.0.1:8080") {
		t.Fatal("valid URL rejected")
	}
}

func TestJoinLocalKeys(t *testing.T) {
	st, e := testfixture.OpenNetworks(filepath.Join(t.TempDir(), "registry.json"))
	if e != nil {
		t.Fatal(e)
	}
	invite, e := st.NewInvite("home", "test-admin")
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var j core.JoinRequest
		if e := json.NewDecoder(r.Body).Decode(&j); e != nil {
			http.Error(w, "bad", 400)
			return
		}
		out, e := st.Join(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), j)
		if e != nil {
			http.Error(w, "denied", 401)
			return
		}
		json.NewEncoder(w).Encode(out)
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "node.json")
	if e = Join(context.Background(), path, server.URL, "test-node", "", "bun0", invite, 51820); e != nil {
		t.Fatal(e)
	}
	s, e := Load(path)
	if e != nil {
		t.Fatal(e)
	}
	priv, e := base64.StdEncoding.DecodeString(s.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	k, e := ecdh.X25519().NewPrivateKey(priv)
	if e != nil {
		t.Fatal(e)
	}
	if base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()) != s.PublicKey {
		t.Fatal("key pair mismatch")
	}
	if st.Snapshot().Nodes[s.ID].PublicKey != s.PublicKey {
		t.Fatal("server public key mismatch")
	}
	if e = Join(context.Background(), path, server.URL, "test-node", "", "bun0", invite, 51820); e == nil {
		t.Fatal("state overwritten")
	}
}

func TestDynamicNetworkValidation(t *testing.T) {
	s := State{PublicKey: key(1)}
	c := core.Config{Network: "office", Prefix: "172.20.1.0/27", IP: "172.20.1.1", ViaGateway: true, Subnet: "192.168.50.0/24", DNS: "172.20.1.2", Peers: []core.Peer{{PublicKey: key(2), IP: "172.20.1.2", Endpoint: "192.0.2.1:51820"}}}
	if e := ValidateConfig(s, c); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(render(s, c)), "AllowedIPs = 172.20.1.0/27, 192.168.50.0/24") {
		t.Fatal("missing custom routes")
	}
	c.Subnet = "172.20.1.0/24"
	if ValidateConfig(s, c) == nil {
		t.Fatal("overlap accepted")
	}
	c.Subnet = ""
	c.Prefix = "0.0.0.0/0"
	if ValidateConfig(s, c) == nil {
		t.Fatal("default route accepted")
	}
}
