package telemetry

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEndpointRestrictions(t *testing.T) {
	for _, endpoint := range []string{"https://127.0.0.1:4318/v1/traces", "http://localhost:4318/v1/traces", "http://192.168.1.1:4318/v1/traces", "http://127.0.0.1:4318/other", "http://user:secret@127.0.0.1:4318/v1/traces", "http://127.0.0.1:4318/v1/traces?secret=yes"} {
		if _, err := New(context.Background(), endpoint); err == nil {
			t.Errorf("accepted %s", endpoint)
		}
	}
}
func TestPrivateRouteSpan(t *testing.T) {
	e := &Exporter{queue: make(chan span, 1)}
	m := http.NewServeMux()
	m.HandleFunc("GET /devices/{id}", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "failed", 503) })
	r := httptest.NewRequest("GET", "/devices/private-id?token=private-token", nil)
	r.Header.Set("Authorization", "Bearer private-credential")
	w := httptest.NewRecorder()
	e.Wrap(m).ServeHTTP(w, r)
	if w.Code != 503 {
		t.Fatal(w.Code)
	}
	s := <-e.queue
	b, _ := json.Marshal(s)
	if s.Name != "GET /devices/{id}" || s.Status["code"] != 2 || strings.Contains(string(b), "private-") {
		t.Fatal(string(b))
	}
	e.Wrap(m).ServeHTTP(httptest.NewRecorder(), r)
	e.Wrap(m).ServeHTTP(httptest.NewRecorder(), r)
	if e.dropped.Load() != 1 {
		t.Fatal("queue not bounded")
	}
}
func TestExport(t *testing.T) {
	received := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		received <- string(b)
		w.Write([]byte(`{}`))
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e, err := New(ctx, server.URL+"/v1/traces")
	if err != nil {
		t.Fatal(err)
	}
	if err = e.send(ctx, []span{{Name: "test"}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(<-received, `"resourceSpans"`) {
		t.Fatal("missing resource envelope")
	}
}
