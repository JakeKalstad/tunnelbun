package agent

import (
	"context"
	"fmt"
	"tunnelbun/internal/core"
	"os/exec"
	"strings"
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
