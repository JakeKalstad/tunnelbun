package control

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type hubTestTransport func(*http.Request) (*http.Response, error)

func (f hubTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestApplicationDockerHub(t *testing.T) {
	old := hubClient
	defer func() { hubClient = old }()
	hubClient = &http.Client{Transport: hubTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "hub.docker.com" || r.URL.Scheme != "https" || r.Header.Get("Authorization") != "" {
			t.Fatal(r.URL)
		}
		body := ""
		switch r.URL.Path {
		case "/v2/search/repositories/":
			if r.URL.Query().Get("query") != "postgres" {
				t.Fatal(r.URL)
			}
			body = `{"results":[{"name":"example/postgres","description":"Example"},{"name":"postgres","is_official":true},{"name":"../unsafe"}]}`
		case "/v2/namespaces/library/repositories/postgres/tags":
			body = `{"results":[{"name":"latest"},{"name":"17"},{"name":"17"},{"name":"bad/tag"}]}`
		default:
			t.Fatal(r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}
	repos, e := searchHub(context.Background(), "postgres")
	if e != nil || len(repos) != 2 || repos[0].Name != "postgres" {
		t.Fatal(repos, e)
	}
	tags, e := hubTags(context.Background(), "postgres")
	if e != nil || len(tags) != 1 || tags[0].Image != "postgres:17" {
		t.Fatal(tags, e)
	}
	if _, e = hubTags(context.Background(), "https://evil.example"); e == nil {
		t.Fatal("accepted arbitrary host")
	}
	if cataloguePreset("library/postgres:17") != "postgres" || cataloguePreset("example/postgres:17") != "custom" {
		t.Fatal("preset mapping")
	}
}
