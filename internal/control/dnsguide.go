package control

import (
	"fmt"
	"strings"

	"tunnelbun/internal/core"
)

// dnsGuide is the same network-scoped instruction set on the setup wizard,
// capabilities workflow and DNS activity page. Commands run only on the gateway.
type dnsGuide struct {
	NetworkID, GatewayName, IPv4, IPv6 string
	Enabled, Assigned, Verified        bool
	Apply, Verify, Diagnostics         string
}

func makeDNSGuide(d core.Data, n core.Network, h core.Health) dnsGuide {
	g := d.Gateways[n.ID]
	node := d.Nodes[g.NodeID]
	v := dnsGuide{
		NetworkID: n.ID, Enabled: g.DNS, Assigned: core.GatewayEligible(d, n.ID),
	}
	if !v.Assigned || !v.Enabled {
		return v
	}
	v.GatewayName = node.Name
	v.IPv4 = node.IP
	v.IPv6 = core.OverlayIPv6(n.Prefix6, node.IP)
	v.Verified = !h.Observed.IsZero() && h.Revision == core.GatewayPolicyRevision(d, n.ID) &&
		h.Tunnel && h.DNS4 && (v.IPv6 == "" || h.DNS6)

	// No dependency on a source checkout, and do not restart the WireGuard tunnel.
	v.Apply = fmt.Sprintf(`(
set -eu
sudo tunnelbunctl check-gateway -id %s
for unit in tunnelbun-dns.service tunnelbun-dns-refresh.service tunnelbun-dns-refresh.timer; do
  systemctl cat "$unit" >/dev/null 2>&1 || {
    echo "Missing $unit; upgrade the existing agent using Guided setup." >&2
    exit 1
  }
done
if ! sudo test -x /usr/local/sbin/tunnelbun-dns-refresh; then
  echo 'Missing DNS refresh helper; upgrade the existing agent using Guided setup.' >&2
  exit 1
fi
if ! test -x /usr/sbin/dnsmasq || ! command -v dig >/dev/null 2>&1; then
  sudo apt-get update
  sudo apt-get install -y dnsmasq-base dnsutils
fi
sudo tunnelbunctl wait-tunnel
sudo systemctl start tunnelbun-dns-refresh.service
sudo systemctl enable --now tunnelbun-dns.service tunnelbun-dns-refresh.timer
systemctl is-active tunnelbun-dns.service
systemctl is-active tunnelbun-dns-refresh.timer
)`, sh(g.NodeID))
	var checks strings.Builder
	for _, ip := range []string{v.IPv4, v.IPv6} {
		if ip == "" {
			continue
		}
		fmt.Fprintf(&checks, "dig +time=2 +tries=1 @%s tunnelbun-health.invalid A\ndig +time=2 +tries=1 @%s example.org A\ndig +time=2 +tries=1 @%s tunnelbun-block-test.invalid A\n", ip, ip, ip)
	}
	v.Verify = strings.TrimSpace(checks.String())
	v.Diagnostics = `sudo systemctl status tunnelbun-dns.service tunnelbun-dns-refresh.timer --no-pager
sudo journalctl -u tunnelbun-dns-refresh.service -u tunnelbun-dns.service -n 80 --no-pager
sudo ss -luntp 'sport = :53'
sudo tunnelbunctl doctor`
	return v
}
