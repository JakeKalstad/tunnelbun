//go:build linux

package agent

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestK3DRelayBidirectionalAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	left, a := net.Pipe()
	b, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	done := make(chan struct{})
	go func() { relayTCP(ctx, a, b); close(done) }()
	for _, x := range []struct {
		from, to net.Conn
		msg      string
	}{{left, right, "TLS client bytes"}, {right, left, "TLS server bytes"}} {
		_ = x.to.SetReadDeadline(time.Now().Add(time.Second))
		_ = x.from.SetWriteDeadline(time.Now().Add(time.Second))
		errch := make(chan error, 1)
		go func() { _, e := x.from.Write([]byte(x.msg)); errch <- e }()
		buf := make([]byte, len(x.msg))
		if _, e := io.ReadFull(x.to, buf); e != nil || string(buf) != x.msg {
			t.Fatalf("relay: %q %v", buf, e)
		}
		if e := <-errch; e != nil {
			t.Fatal(e)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("relay did not stop")
	}
}
