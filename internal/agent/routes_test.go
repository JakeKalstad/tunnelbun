package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tunnelbun/internal/core"
)

// Fake the ip and wg commands so command ordering and rollback can be
// exercised without CAP_NET_ADMIN or changes to the host routing table.
func routeTestTools(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("ROUTE_TEST_DIR", dir)
	ipScript := `#!/bin/sh
printf 'ip %s\n' "$*" >> "$ROUTE_TEST_DIR/commands"
case "$*" in
  '-j -d link show'|'-j route show table main'|'-6 -j route show table main') printf '[]\n';;
  'link set dev bun0 up') touch "$ROUTE_TEST_DIR/up";;
  'link del dev bun0') rm -f "$ROUTE_TEST_DIR/up";;
  'route add '*|'-6 route add '*)
    if [ ! -f "$ROUTE_TEST_DIR/up" ]; then
      echo 'RTNETLINK answers: Network is down' >&2; exit 2
    fi
    if [ "${ROUTE_TEST_FAIL:-}" = "$*" ]; then
      echo 'RTNETLINK answers: File exists' >&2; exit 2
    fi;;
esac
`
	wgScript := `#!/bin/sh
printf 'wg %s\n' "$*" >> "$ROUTE_TEST_DIR/commands"
cat >/dev/null
`
	for name, script := range map[string]string{"ip": ipScript, "wg": wgScript} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestCreateRoutesAfterLinkUp(t *testing.T) {
	dir := routeTestTools(t)
	s := State{ID: "route-test", Interface: "bun0", Port: 8888, PrivateKey: key(1)}
	c := core.Config{IP: "10.203.2.1", Prefix: "10.203.2.0/24", IP6: "fd00:1234::1", Prefix6: "fd00:1234::/64", Subnet: "192.168.50.0/24", Subnet6: "fd00:5678::/64"}
	if err := create(context.Background(), s, c); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "commands"))
	if err != nil {
		t.Fatal(err)
	}
	log := string(data)
	previous := -1
	for _, command := range []string{"ip addr add 10.203.2.1/32", "ip -6 addr add fd00:1234::1/128", "wg syncconf bun0", "ip link set dev bun0 up", "ip route add 10.203.2.0/24", "ip route add 192.168.50.0/24", "ip -6 route add fd00:1234::/64", "ip -6 route add fd00:5678::/64"} {
		pos := strings.Index(log, command)
		if pos <= previous {
			t.Fatalf("missing or out-of-order %q:\n%s", command, log)
		}
		previous = pos
	}
}

func TestCreateRouteFailureRetainsDiagnosticAndRollsBack(t *testing.T) {
	dir := routeTestTools(t)
	t.Setenv("ROUTE_TEST_FAIL", "route add 10.203.2.0/24 dev bun0")
	s := State{ID: "route-test", Interface: "bun0", Port: 8888, PrivateKey: key(1)}
	c := core.Config{IP: "10.203.2.1", Prefix: "10.203.2.0/24"}
	err := create(context.Background(), s, c)
	if err == nil || !strings.Contains(err.Error(), "RTNETLINK answers: File exists") {
		t.Fatalf("missing kernel diagnostic: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "commands"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(data), "ip link del dev bun0\n") {
		t.Fatalf("missing rollback:\n%s", data)
	}
	if _, err := os.Stat(filepath.Join(dir, "up")); !os.IsNotExist(err) {
		t.Fatalf("link was not rolled back: %v", err)
	}
}
