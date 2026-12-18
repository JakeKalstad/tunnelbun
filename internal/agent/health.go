package agent

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"tunnelbun/internal/core"
)

func LANHints(iface string) []core.LANHint {
	ifs, _ := net.Interfaces()
	var hints []core.LANHint
	seen := map[core.LANHint]bool{}
	for _, i := range ifs {
		if i.Name == iface || !ifaceRE.MatchString(i.Name) || i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			p, e := netip.ParsePrefix(a.String())
			if e != nil || p.Addr().IsLinkLocalUnicast() {
				continue
			}
			prefix := p.Masked().String()
			h := core.LANHint{Interface: i.Name, Prefix: prefix, Address: p.Addr().String()}
			if core.ValidLANHint(prefix) && !seen[h] && len(hints) < 32 {
				hints = append(hints, h)
				seen[h] = true
			}
		}
	}
	return hints
}

// ResolveLAN refuses ambiguous or mismatched LAN routes instead of guessing.
func ResolveLAN(hints []core.LANHint, subnet, subnet6 string) (string, error) {
	if subnet == "" && subnet6 == "" {
		return "", nil
	}
	matches := map[string]int{}
	want := 0
	if subnet != "" {
		want |= 1
	}
	if subnet6 != "" {
		want |= 2
	}
	for _, h := range hints {
		if h.Prefix == subnet {
			matches[h.Interface] |= 1
		}
		if h.Prefix == subnet6 {
			matches[h.Interface] |= 2
		}
	}
	selected := ""
	for iface, m := range matches {
		if m&want == want {
			if selected != "" {
				return "", fmt.Errorf("multiple interfaces match advertised LAN; select one explicitly")
			}
			selected = iface
		}
	}
	if selected == "" {
		return "", fmt.Errorf("no interface matches advertised LAN prefix(es); check actual on-link prefixes or specify interface")
	}
	return selected, nil
}
func sysctlOn(path string) bool {
	b, e := os.ReadFile(path)
	return e == nil && strings.TrimSpace(string(b)) == "1"
}

// Encode each DNS label using its actual byte length. A malformed QNAME
// causes both IPv4 and IPv6 resolver probes to fail before reaching the answer.
func dnsHealthQuery() []byte {
	q := []byte{0x4d, 0x47, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split("tunnelbun-health.invalid", ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0, 0, 1, 0, 1) // root label, A, IN
}

func dnsHealthy(ctx context.Context, addr string) bool {
	if addr == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	c, e := (&net.Dialer{}).DialContext(ctx, "udp", net.JoinHostPort(addr, "53"))
	if e != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	q := dnsHealthQuery()
	if _, e = c.Write(q); e != nil {
		return false
	}
	b := make([]byte, 512)
	n, e := c.Read(b)
	return e == nil && n >= 12 && binary.BigEndian.Uint16(b) == 0x4d47 && b[2]&0x80 != 0 && (b[3]&15) == 0 && binary.BigEndian.Uint16(b[6:8]) > 0
}
func sendHealth(ctx context.Context, cl *http.Client, s State, c core.Config, active, firewall bool, reason string) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	h := core.Health{AccessPolicyVersion: 1, Revision: c.GatewayRevision, ListenPort: s.Port, LAN: LANHints(s.Interface), Error: reason}
	if active {
		if owned, e := owned(ctx, s); e == nil && owned {
			if b, e := exec.CommandContext(ctx, "wg", "show", s.Interface, "listen-port").Output(); e == nil && strings.TrimSpace(string(b)) == strconv.Itoa(s.Port) {
				h.Tunnel = true
			}
		}
	}
	h.Forward4 = sysctlOn("/proc/sys/net/ipv4/ip_forward")
	h.Forward6 = sysctlOn("/proc/sys/net/ipv6/conf/all/forwarding")
	if firewall && h.Tunnel {
		h.Firewall = exec.CommandContext(ctx, "nft", "list", "table", "inet", "tunnelbun_"+core.Hash(s.ID)[:16]).Run() == nil
	}
	if h.Tunnel {
		byKey := map[string]core.PeerHealth{}
		for _, p := range c.Peers {
			byKey[p.PublicKey] = core.PeerHealth{ID: p.ID}
		}
		if b, e := exec.CommandContext(ctx, "wg", "show", s.Interface, "latest-handshakes").Output(); e == nil {
			for _, line := range strings.Split(string(b), "\n") {
				f := strings.Fields(line)
				if len(f) != 2 {
					continue
				}
				p, ok := byKey[f[0]]
				if !ok {
					continue
				}
				v, _ := strconv.ParseInt(f[1], 10, 64)
				p.Latest = v
				byKey[f[0]] = p
				age := time.Since(time.Unix(v, 0))
				if v > 0 && age >= 0 && age < 3*time.Minute {
					h.Handshake = true
				}
			}
		}
		if b, e := exec.CommandContext(ctx, "wg", "show", s.Interface, "transfer").Output(); e == nil {
			for _, line := range strings.Split(string(b), "\n") {
				f := strings.Fields(line)
				if len(f) != 3 {
					continue
				}
				p, ok := byKey[f[0]]
				if !ok {
					continue
				}
				p.RX, _ = strconv.ParseUint(f[1], 10, 64)
				p.TX, _ = strconv.ParseUint(f[2], 10, 64)
				byKey[f[0]] = p
			}
		}
		for _, p := range c.Peers {
			if len(h.Peers) >= 128 {
				break
			}
			h.Peers = append(h.Peers, byKey[p.PublicKey])
		}
	}

	if c.Gateway && c.GatewayDNS && h.Tunnel {
		h.DNS4 = dnsHealthy(ctx, c.IP)
		h.DNS6 = dnsHealthy(ctx, c.IP6)
	}
	_, _ = request(ctx, cl, "POST", s.Server+"/api/v1/nodes/"+s.ID+"/health", s.Token, h, nil)
}
