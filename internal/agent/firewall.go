package agent

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
	"tunnelbun/internal/core"
)

// FirewallRules owns only a device-specific table. Other firewall policies still apply.
func FirewallRules(s State, c core.Config, lan string) (string, error) {
	if err := ValidateConfig(s, c); err != nil {
		return "", err
	}
	if !ifaceRE.MatchString(s.Interface) || !idRE.MatchString(s.ID) {
		return "", fmt.Errorf("invalid interface or device ID")
	}
	if lan != "" && (!ifaceRE.MatchString(lan) || lan == s.Interface || lan == "lo") {
		return "", fmt.Errorf("invalid LAN interface")
	}
	if c.Gateway && (c.GatewaySubnet != "" || c.GatewaySubnet6 != "") && lan == "" {
		return "", fmt.Errorf("LAN interface required for advertised subnet")
	}
	table := "tunnelbun_" + core.Hash(s.ID)[:16]
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\ndelete table inet %s\nadd table inet %s\nadd chain inet %s forward { type filter hook forward priority -5; policy accept; }\n", table, table, table, table)
	rule := func(chain, expression string) { fmt.Fprintf(&b, "add rule inet %s %s %s\n", table, chain, expression) }
	mesh := fmt.Sprintf("%q", s.Interface)
	if c.AccessRestricted {
		for _, grant := range c.AccessRules {
			add := func(family, src, dst, own string) {
				if src == "" || dst == "" {
					return
				}
				if dst == own {
					return
				} // local services are handled in input
				rule("forward", fmt.Sprintf("iifname %s oifname %s %s saddr %s %s daddr %s %s dport %d accept", mesh, mesh, family, src, family, dst, grant.Protocol, grant.Port))
				rule("forward", fmt.Sprintf("iifname %s oifname %s %s saddr %s %s daddr %s %s sport %d ct direction reply ct state established accept", mesh, mesh, family, dst, family, src, grant.Protocol, grant.Port))
			}
			add("ip", grant.Source, grant.Destination, c.IP)
			add("ip6", grant.Source6, grant.Destination6, c.IP6)
		}
	} else if c.Gateway {
		rule("forward", fmt.Sprintf("iifname %s oifname %s ip saddr %s ip daddr %s accept", mesh, mesh, c.Prefix, c.Prefix))
		if c.Prefix6 != "" {
			rule("forward", fmt.Sprintf("iifname %s oifname %s ip6 saddr %s ip6 daddr %s accept", mesh, mesh, c.Prefix6, c.Prefix6))
		}
		if c.GatewaySubnet != "" || c.GatewaySubnet6 != "" {
			fmt.Fprintf(&b, "add chain inet %s postrouting { type nat hook postrouting priority srcnat; policy accept; }\n", table)
		}
		if c.GatewaySubnet != "" {
			l := fmt.Sprintf("%q", lan)
			rule("forward", fmt.Sprintf("iifname %s oifname %s ip saddr %s ip daddr %s accept", mesh, l, c.Prefix, c.GatewaySubnet))
			rule("forward", fmt.Sprintf("iifname %s oifname %s ip saddr %s ip daddr %s ct state established,related accept", l, mesh, c.GatewaySubnet, c.Prefix))
			rule("postrouting", fmt.Sprintf("oifname %s ip saddr %s ip daddr %s masquerade", l, c.Prefix, c.GatewaySubnet))
		}
		if c.GatewaySubnet6 != "" {
			l := fmt.Sprintf("%q", lan)
			rule("forward", fmt.Sprintf("iifname %s oifname %s ip6 saddr %s ip6 daddr %s accept", mesh, l, c.Prefix6, c.GatewaySubnet6))
			rule("forward", fmt.Sprintf("iifname %s oifname %s ip6 saddr %s ip6 daddr %s ct state established,related accept", l, mesh, c.GatewaySubnet6, c.Prefix6))
			rule("postrouting", fmt.Sprintf("oifname %s ip6 saddr %s ip6 daddr %s masquerade", l, c.Prefix6, c.GatewaySubnet6))
		}
	}
	rule("forward", "iifname "+mesh+" drop")
	rule("forward", "oifname "+mesh+" drop")
	fmt.Fprintf(&b, "add chain inet %s input { type filter hook input priority -5; policy accept; }\n", table)
	for _, proto := range []string{"udp", "tcp"} {
		if c.Gateway && c.GatewayDNS {
			rule("input", fmt.Sprintf("iifname \"lo\" ip daddr %s %s dport 53 accept", c.IP, proto))
			rule("input", fmt.Sprintf("iifname %s ip saddr %s ip daddr %s %s dport 53 accept", mesh, c.Prefix, c.IP, proto))
		}
		rule("input", fmt.Sprintf("ip daddr %s %s dport 53 drop", c.IP, proto))
		if c.IP6 != "" {
			if c.Gateway && c.GatewayDNS {
				rule("input", fmt.Sprintf("iifname \"lo\" ip6 daddr %s %s dport 53 accept", c.IP6, proto))
				rule("input", fmt.Sprintf("iifname %s ip6 saddr %s ip6 daddr %s %s dport 53 accept", mesh, c.Prefix6, c.IP6, proto))
			}
			rule("input", fmt.Sprintf("ip6 daddr %s %s dport 53 drop", c.IP6, proto))
		}
	}
	// Optional native mDNS responder accepts only the overlay interface and
	// gateway IPv4 or the explicitly routed mDNS group. No extra peer routes.
	if c.Gateway && c.Discovery && !c.AccessRestricted {
		rule("input", fmt.Sprintf("iifname %s ip saddr %s ip daddr %s udp dport 5353 accept", mesh, c.Prefix, c.IP))
		rule("input", fmt.Sprintf("iifname %s ip saddr %s ip daddr 224.0.0.251 udp dport 5353 accept", mesh, c.Prefix))
	}
	rule("input", fmt.Sprintf("ip daddr %s udp dport 5353 drop", c.IP))
	rule("input", fmt.Sprintf("iifname %s ip daddr 224.0.0.251 udp dport 5353 drop", mesh))
	if c.AccessRestricted {
		for _, grant := range c.AccessRules {
			add := func(family, src, dst, own string) {
				if src == "" || dst == "" || dst != own {
					return
				}
				rule("input", fmt.Sprintf("iifname %s %s saddr %s %s daddr %s %s dport %d accept", mesh, family, src, family, dst, grant.Protocol, grant.Port))
			}
			add("ip", grant.Source, grant.Destination, c.IP)
			add("ip6", grant.Source6, grant.Destination6, c.IP6)
		}
		// Replies to host-initiated traffic are not new inbound connections.
		rule("input", "iifname "+mesh+" ct direction reply ct state established accept")
		rule("input", "iifname "+mesh+" drop")
	}
	return b.String(), nil
}
func applyFirewall(ctx context.Context, s State, c core.Config, lan string) error {
	rules, e := FirewallRules(s, c, lan)
	if e != nil {
		return e
	}
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	out, e := cmd.CombinedOutput()
	if e != nil {
		return fmt.Errorf("nft: %w: %s", e, out)
	}
	return nil
}

// leaseRules installs an independent early drop gate for all mesh traffic.
// An empty timed set is quarantine; only a successfully applied controller
// policy may add an expiring entry. Kernel expiry does not require this process.
func leaseRules(s State, ttl time.Duration) (string, error) {
	if !ifaceRE.MatchString(s.Interface) || !idRE.MatchString(s.ID) || ttl < 0 || ttl > 24*time.Hour {
		return "", fmt.Errorf("invalid tunnel lease")
	}
	table := "tunnelbun_lease_" + core.Hash(s.ID)[:16]
	mesh := fmt.Sprintf("%q", s.Interface)
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %[1]s\ndelete table inet %[1]s\nadd table inet %[1]s\nadd set inet %[1]s live { type ifname; flags timeout; }\n", table)
	if ttl > 0 {
		fmt.Fprintf(&b, "add element inet %s live { %s timeout %dms }\n", table, mesh, ttl.Milliseconds())
	}
	for _, hook := range []string{"input", "output", "forward"} {
		fmt.Fprintf(&b, "add chain inet %s %s { type filter hook %s priority -10; policy accept; }\n", table, hook, hook)
		if hook != "output" {
			fmt.Fprintf(&b, "add rule inet %s %s iifname %s iifname != @live drop\n", table, hook, mesh)
		}
		if hook != "input" {
			fmt.Fprintf(&b, "add rule inet %s %s oifname %s oifname != @live drop\n", table, hook, mesh)
		}
	}
	return b.String(), nil
}

func applyLease(ctx context.Context, s State, ttl time.Duration) error {
	rules, err := leaseRules(s, ttl)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("mesh lease: %w: %s", err, out)
	}
	return nil
}

func removeLease(ctx context.Context, s State) error {
	if !idRE.MatchString(s.ID) {
		return fmt.Errorf("invalid device ID")
	}
	table := "tunnelbun_lease_" + core.Hash(s.ID)[:16]
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("add table inet %[1]s\ndelete table inet %[1]s\n", table))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("remove mesh lease: %w: %s", err, out)
	}
	return nil
}
