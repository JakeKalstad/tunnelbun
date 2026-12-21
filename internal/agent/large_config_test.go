package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"tunnelbun/internal/core"
)

type scaleTransport func(*http.Request) (*http.Response, error)

func (f scaleTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestLargeGatewayConfigReader(t *testing.T) {
	peers := make([]core.Peer, 8000)
	for i := range peers {
		peers[i] = core.Peer{Name: strings.Repeat("n", 63), PublicKey: strings.Repeat("k", 44), ID: strings.Repeat("i", 22)}
	}
	body, err := json.Marshal(core.Config{Peers: peers})
	if err != nil || len(body) <= 1<<20 {
		t.Fatal("fixture not large enough", len(body), err)
	}
	client := &http.Client{Transport: scaleTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
	})}
	var cfg core.Config
	if _, err = request(context.Background(), client, "GET", "https://scale.local/config", "", nil, &cfg); err != nil || len(cfg.Peers) != len(peers) {
		t.Fatal(err, len(cfg.Peers))
	}
	var generic map[string]any
	if _, err = request(context.Background(), client, "GET", "https://scale.local/other", "", nil, &generic); err == nil {
		t.Fatal("normal response limit bypassed")
	}
}
