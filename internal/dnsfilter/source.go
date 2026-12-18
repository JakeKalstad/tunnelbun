package dnsfilter

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Fixed HTTPS source: no arbitrary URL fetching from the control plane.
const SourceURL = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
const SourceName = "StevenBlack unified hosts"

// UpdateSource validates a bounded download before replacing the last good cache.
func UpdateSource(ctx context.Context, path string) error {
	cl := &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return fmt.Errorf("blocklist redirects disabled") }}
	return updateSource(ctx, cl, SourceURL, path)
}
func updateSource(ctx context.Context, cl *http.Client, url, path string) error {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if e != nil {
		return e
	}
	resp, e := cl.Do(req)
	if e != nil {
		return e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("blocklist source HTTP %d", resp.StatusCode)
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".blocklist-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	n, e := io.Copy(f, io.LimitReader(resp.Body, (32<<20)+1))
	if e != nil {
		return e
	}
	if n > 32<<20 {
		return fmt.Errorf("blocklist too large")
	}
	if e = f.Close(); e != nil {
		return e
	}
	list, e := load(f.Name())
	if e != nil {
		return e
	}
	if len(list) < 1000 {
		return fmt.Errorf("blocklist rejected: fewer than 1000 valid domains")
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	return nil
}
