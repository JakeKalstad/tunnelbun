//go:build linux

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Opt-in: needs a disposable privileged Linux host, iproute2, nft and ping.
// Two private namespaces ensure no test routes or firewall rules touch the host.
func TestLiveMeshLease(t *testing.T) {
	if os.Getenv("TUNNELBUN_LIVE_NETWORK_TEST") != "1" {
		t.Skip("set TUNNELBUN_LIVE_NETWORK_TEST=1 on a disposable privileged Linux host")
	}
	for _, tool := range []string{"ip", "nft", "ping"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatal(err)
		}
	}
	id := fmt.Sprintf("%x", os.Getpid())
	a, b := "tb-la-"+id, "tb-lb-"+id
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
	}
	run("ip", "netns", "add", a)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", a).Run() })
	run("ip", "netns", "add", b)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", b).Run() })
	run("ip", "-n", a, "link", "add", "bun0", "type", "veth", "peer", "name", "peer0", "netns", b)
	run("ip", "-n", a, "addr", "add", "198.18.0.1/30", "dev", "bun0")
	run("ip", "-n", b, "addr", "add", "198.18.0.2/30", "dev", "peer0")
	run("ip", "-n", a, "link", "set", "bun0", "up")
	run("ip", "-n", b, "link", "set", "peer0", "up")
	s := State{ID: "abcdefghijklmnopqrstuv", Interface: "bun0"}
	apply := func(ttl time.Duration) {
		t.Helper()
		rules, err := leaseRules(s, ttl)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("ip", "netns", "exec", a, "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(rules)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft: %v: %s", err, out)
		}
	}
	ping := func(ns, addr string) bool {
		return exec.Command("ip", "netns", "exec", ns, "ping", "-n", "-c", "1", "-W", "1", addr).Run() == nil
	}
	if !ping(b, "198.18.0.1") {
		t.Fatal("test topology is not connected")
	}
	apply(0)
	if ping(b, "198.18.0.1") || ping(a, "198.18.0.2") {
		t.Fatal("quarantine leaked traffic")
	}
	apply(5 * time.Second)
	if !ping(b, "198.18.0.1") || !ping(a, "198.18.0.2") {
		t.Fatal("valid lease did not pass traffic")
	}
	time.Sleep(6 * time.Second)
	if ping(b, "198.18.0.1") || ping(a, "198.18.0.2") {
		t.Fatal("expired lease leaked traffic")
	}
	apply(5 * time.Second)
	if !ping(b, "198.18.0.1") {
		t.Fatal("renewed lease did not pass traffic")
	}
}
