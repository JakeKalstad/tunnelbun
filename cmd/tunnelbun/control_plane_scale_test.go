package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"tunnelbun/internal/agent"
	"tunnelbun/internal/control"
	"tunnelbun/internal/core"
)

// Opt-in: uses real SQLite persistence and production HTTP handlers with
// synthetic enrolled identities. No existing installation or host network is touched.
func TestControlPlaneScale(t *testing.T) {
	counts := os.Getenv("TUNNELBUN_SCALE_COUNTS")
	if counts == "" {
		t.Skip("run make scale-check")
	}
	concurrency := 32
	if v := os.Getenv("TUNNELBUN_SCALE_CONCURRENCY"); v != "" {
		n, e := strconv.Atoi(v)
		if e != nil || n < 1 || n > 256 {
			t.Fatal("invalid concurrency")
		}
		concurrency = n
	}
	transport := os.Getenv("TUNNELBUN_SCALE_TRANSPORT")
	if transport == "" {
		transport = "handler"
	}
	if transport != "handler" && transport != "tcp" {
		t.Fatal("invalid transport")
	}
	for _, v := range strings.Split(counts, ",") {
		count, e := strconv.Atoi(v)
		if e != nil || count < 2 || count > 20000 {
			t.Fatal("device count must be 2–20000")
		}
		t.Run(v, func(t *testing.T) { runScale(t, count, concurrency, transport) })
	}
}

func runScale(t *testing.T, count, concurrency int, transport string) {
	t.Setenv("DATABASE_DRIVER", "sqlite")
	t.Setenv("DATABASE_DSN_FILE", "")
	t.Setenv("DATABASE_FORMAT", "")
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if e := os.WriteFile(pw, []byte("scale-test-password-only"), 0600); e != nil {
		t.Fatal(e)
	}
	db, e := openControllerStorage(filepath.Join(dir, "state.sqlite3"), "", "admin", pw, true)
	if e != nil {
		t.Fatal(e)
	}
	defer db.close()
	if e = db.network.CreateNetwork(core.Network{ID: "scale", Name: "Scale fixture", Prefix: "10.42.0.0/16"}, "admin"); e != nil {
		t.Fatal(e)
	}
	devices := make([]core.JoinResponse, count)
	keys := make([]string, count)
	seedStart := time.Now()
	for i := range devices {
		hash := sha256.Sum256([]byte(fmt.Sprintf("scale-public-fixture-%d", i)))
		keys[i] = base64.StdEncoding.EncodeToString(hash[:])
		endpoint := ""
		if i == 0 {
			endpoint = "192.0.2.10:51820"
		}
		devices[i], e = db.network.EnrollAuthorized("scale", "admin", core.JoinRequest{Name: fmt.Sprintf("test-device-%06d", i), PublicKey: keys[i], Endpoint: endpoint}, false)
		if e != nil {
			t.Fatalf("enroll %d: %v", i, e)
		}
	}
	if e = db.network.SetGateway("scale", devices[0].ID, "", "admin", false); e != nil {
		t.Fatal(e)
	}
	seedElapsed := time.Since(seedStart)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handler, e := control.New(ctx, db.network, control.Settings{BaseURL: "https://scale.local", IdentityStore: db.identity, CommitDomains: db.commitDomains, AuditHistory: db.audit})
	if e != nil {
		t.Fatal(e)
	}
	base := "https://scale.local"
	var client *http.Client
	if transport == "tcp" {
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		base = server.URL
		client = server.Client()
		client.Timeout = 10 * time.Second
	}
	call := func(method, path, token string, body []byte) (int, []byte, error) {
		req := httptest.NewRequest(method, base+path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Tunnelbun-Access-Policy", "1")
		if client == nil {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			return w.Code, w.Body.Bytes(), nil
		}
		req.RequestURI = ""
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		return resp.StatusCode, b, err
	}
	path := func(i int) string { return "/api/v1/nodes/" + devices[i].ID }
	// Gateway configuration is measured separately; validate the full peer set
	// against the same parser used by the real polling agent.
	gatewayStart := time.Now()
	status, body, e := call("GET", path(0)+"/config", devices[0].Token, nil)
	gatewayTime := time.Since(gatewayStart)
	var cfg core.Config
	if status != 200 || e != nil || json.Unmarshal(body, &cfg) != nil || len(cfg.Peers) != count-1 {
		t.Fatal("gateway configuration mismatch", status, e, len(cfg.Peers))
	}
	if e = agent.ValidateConfig(agent.State{PublicKey: keys[0]}, cfg); e != nil {
		t.Fatal(e)
	}
	gatewayBytes := len(body)
	before, e := db.audit(0, 1)
	if e != nil || len(before) != 1 {
		t.Fatal("audit unavailable", e)
	}
	// One concurrent round: every enrolled device polls config, every device
	// except the gateway posts a health sample (no rate-limit shortcuts).
	type sample struct {
		config, health time.Duration
		bytes          int
		err            error
	}
	samples := make([]sample, count-1)
	jobs := make(chan int)
	var wg sync.WaitGroup
	start := time.Now()
	for j := 0; j < concurrency; j++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				began := time.Now()
				code, b, err := call("GET", path(i)+"/config", devices[i].Token, nil)
				r := sample{config: time.Since(began), bytes: len(b)}
				var c core.Config
				if code != 200 || err != nil || json.Unmarshal(b, &c) != nil || !c.ViaGateway || len(c.Peers) != 1 || c.Peers[0].ID != devices[0].ID {
					r.err = fmt.Errorf("config device %d status=%d error=%v", i, code, err)
				} else {
					began = time.Now()
					code, b, err = call("POST", path(i)+"/health", devices[i].Token, []byte(`{"Tunnel":true,"ListenPort":51820}`))
					r.health = time.Since(began)
					r.bytes += len(b)
					if code != 200 || err != nil {
						r.err = fmt.Errorf("health device %d status=%d error=%v", i, code, err)
					}
				}
				samples[i-1] = r
			}
		}()
	}
	for i := 1; i < count; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	elapsed := time.Since(start)
	config, health := make([]time.Duration, 0, count-1), make([]time.Duration, 0, count-1)
	var total int
	for _, r := range samples {
		if r.err != nil {
			t.Fatal(r.err)
		}
		config = append(config, r.config)
		health = append(health, r.health)
		total += r.bytes
	}
	percentile := func(a []time.Duration, q float64) time.Duration {
		sort.Slice(a, func(i, j int) bool { return a[i] < a[j] })
		return a[int(float64(len(a)-1)*q)]
	}
	// Explicit revocation after saturation must immediately deny config.
	if e = db.network.Revoke(devices[count-1].ID, "admin"); e != nil {
		t.Fatal(e)
	}
	status, _, e = call("GET", path(count-1)+"/config", devices[count-1].Token, nil)
	if e != nil || status != 401 && status != 403 {
		t.Fatal("revoked device config not denied", status, e)
	}
	t.Logf("SCALE devices=%d workers=%d transport=%s seed=%s gateway_config=%s gateway_bytes=%d requests=%d elapsed=%s req_per_sec=%.0f config_p50=%s config_p95=%s config_p99=%s health_p50=%s health_p95=%s health_p99=%s response_bytes=%d revoke=pass", count, concurrency, transport, seedElapsed.Round(time.Millisecond), gatewayTime.Round(time.Microsecond), gatewayBytes, 2*(count-1), elapsed.Round(time.Millisecond), float64(2*(count-1))/elapsed.Seconds(), percentile(config, .50).Round(time.Microsecond), percentile(config, .95).Round(time.Microsecond), percentile(config, .99).Round(time.Microsecond), percentile(health, .50).Round(time.Microsecond), percentile(health, .95).Round(time.Microsecond), percentile(health, .99).Round(time.Microsecond), total)
}
