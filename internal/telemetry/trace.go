// Package telemetry exports minimal, privacy-preserving OTLP HTTP server spans.
package telemetry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync/atomic"
	"time"
)

type span struct {
	TraceID    string         `json:"traceId"`
	SpanID     string         `json:"spanId"`
	Name       string         `json:"name"`
	Kind       int            `json:"kind"`
	Start      string         `json:"startTimeUnixNano"`
	End        string         `json:"endTimeUnixNano"`
	Attributes []attribute    `json:"attributes"`
	Status     map[string]int `json:"status,omitempty"`
}
type attribute struct {
	Key   string            `json:"key"`
	Value map[string]string `json:"value"`
}

func attr(k, v string) attribute { return attribute{k, map[string]string{"stringValue": v}} }

type Exporter struct {
	endpoint string
	queue    chan span
	dropped  atomic.Uint64
	failed   atomic.Uint64
	client   *http.Client
}

// New only accepts a literal loopback collector endpoint. No proxy or redirects.
// Export is best effort, bounded, and never delays request handling.
func New(ctx context.Context, endpoint string) (*Exporter, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/v1/traces" || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() || u.Port() == "" {
		return nil, fmt.Errorf("trace endpoint must be http://<literal-loopback>:<port>/v1/traces")
	}
	e := &Exporter{endpoint: endpoint, queue: make(chan span, 256), client: &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext, MaxIdleConns: 1, IdleConnTimeout: 30 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	go e.run(ctx)
	return e, nil
}
func (e *Exporter) run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	defer e.client.CloseIdleConnections()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			batch := make([]span, 0, 64)
		drain:
			for len(batch) < 64 {
				select {
				case s := <-e.queue:
					batch = append(batch, s)
				default:
					break drain
				}
			}
			if len(batch) > 0 && e.send(ctx, batch) != nil {
				e.failed.Add(uint64(len(batch)))
			}
			if n, f := e.dropped.Swap(0), e.failed.Swap(0); n+f > 0 {
				log.Printf("telemetry spans dropped=%d export_failed=%d", n, f)
			}
		}
	}
}
func (e *Exporter) send(ctx context.Context, batch []span) error {
	payload := map[string]any{"resourceSpans": []any{map[string]any{"resource": map[string]any{"attributes": []attribute{attr("service.name", "tunnelbun-controller")}}, "scopeSpans": []any{map[string]any{"scope": map[string]string{"name": "tunnelbun.http"}, "spans": batch}}}}}
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("collector status %d", resp.StatusCode)
	}
	var result struct {
		PartialSuccess struct {
			Rejected string `json:"rejectedSpans"`
		} `json:"partialSuccess"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&result); err != nil {
		return err
	}
	if result.PartialSuccess.Rejected != "" && result.PartialSuccess.Rejected != "0" {
		return fmt.Errorf("collector rejected spans")
	}
	return nil
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *statusWriter) WriteHeader(code int) {
	if w.status != 0 {
		return
	}
	if code >= 200 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}
func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(200)
	}
	return w.ResponseWriter.Write(p)
}
func (e *Exporter) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		// Only router patterns are exported, never raw paths, queries, headers or bodies.
		route := r.Pattern
		if route == "" {
			route = "unmatched"
		}
		status := sw.status
		if status == 0 {
			status = 200
		}
		var ids [24]byte
		if _, err := rand.Read(ids[:]); err != nil {
			return
		}
		s := span{TraceID: hex.EncodeToString(ids[:16]), SpanID: hex.EncodeToString(ids[16:]), Name: route, Kind: 2, Start: strconv.FormatInt(start.UnixNano(), 10), End: strconv.FormatInt(time.Now().UnixNano(), 10), Attributes: []attribute{attr("http.route", route), {Key: "http.response.status_code", Value: map[string]string{"intValue": strconv.Itoa(status)}}}}
		if status >= 500 {
			s.Status = map[string]int{"code": 2}
		}
		select {
		case e.queue <- s:
		default:
			e.dropped.Add(1)
		}
	})
}
