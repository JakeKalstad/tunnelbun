package agent

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"tunnelbun/internal/core"
	"tunnelbun/pkg/tunnelbunclient"
)

type State struct {
	Server, ID, Token, PrivateKey, PublicKey string
	Port                                     int
	Interface                                string
	CA                                       []byte `json:"ca,omitempty"`
	localDNSPreferencePath                   string
}

var ifaceRE = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,14}$`)
var idRE = regexp.MustCompile(`^[a-zA-Z0-9_-]{22}$`)

func validServer(s string) bool {
	u, e := url.Parse(s)
	return e == nil && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && (u.Path == "" || u.Path == "/") && (u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")))
}
func validState(s State) bool {
	return validServer(s.Server) && idRE.MatchString(s.ID) && len(s.Token) == 43 && core.ValidKey(s.PrivateKey) && core.ValidKey(s.PublicKey) && s.Port > 0 && s.Port <= 65535 && ifaceRE.MatchString(s.Interface)
}
func Load(path string) (State, error) {
	var s State
	info, e := os.Lstat(path)
	if e != nil {
		return s, e
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return s, errors.New("state must be a private regular file")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return s, e
	}
	e = json.Unmarshal(b, &s)
	if e != nil || !validState(s) {
		return State{}, errors.New("invalid local state")
	}
	s.localDNSPreferencePath = path + ".local-dns"
	return s, nil
}
func request(ctx context.Context, c *http.Client, method, uri, token string, input, output any) (int, error) {
	var b io.Reader
	if input != nil {
		v, e := json.Marshal(input)
		if e != nil {
			return 0, e
		}
		b = bytes.NewReader(v)
	}
	r, e := http.NewRequestWithContext(ctx, method, uri, b)
	if e != nil {
		return 0, e
	}
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("X-Tunnelbun-Access-Policy", "1")
	r.Header.Set("Content-Type", "application/json")
	resp, e := c.Do(r)
	if e != nil {
		return 0, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return resp.StatusCode, fmt.Errorf("control plane returned HTTP %d", resp.StatusCode)
	}
	if output == nil {
		return resp.StatusCode, nil
	}
	limit := int64(1 << 20)
	// A /16 gateway can legitimately receive thousands of descriptors.
	// Keep other endpoints at the original 1 MiB response ceiling.
	if _, ok := output.(*core.Config); ok {
		limit = 32 << 20
	}
	bounded := &io.LimitedReader{R: resp.Body, N: limit + 1}
	d := json.NewDecoder(bounded)
	if e = d.Decode(output); e != nil {
		return resp.StatusCode, e
	}
	if d.Decode(new(any)) != io.EOF || bounded.N <= 0 {
		return resp.StatusCode, errors.New("oversized or unexpected trailing response")
	}
	return resp.StatusCode, nil
}
func Join(ctx context.Context, path, server, name, endpoint, iface, invite string, port int, ca ...[]byte) error {
	if _, e := os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		return errors.New("state already exists or is inaccessible")
	}
	if !validServer(server) || !ifaceRE.MatchString(iface) || port < 1 || port > 65535 || !core.ValidName(name) || !core.ValidEndpoint(endpoint) || len(invite) != 43 {
		return errors.New("invalid join settings")
	}
	k, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	raw := k.Bytes()
	raw[0] &= 248
	raw[31] &= 127
	raw[31] |= 64
	priv := base64.StdEncoding.EncodeToString(raw)
	pub := base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	s := State{Server: strings.TrimRight(server, "/"), PrivateKey: priv, PublicKey: pub, Port: port, Interface: iface}
	if len(ca) > 0 {
		s.CA = ca[0]
	}
	cl, e := controllerHTTP(s)
	if e != nil {
		return e
	}
	var out core.JoinResponse
	_, e = request(ctx, cl, "POST", s.Server+"/api/v1/join", invite, core.JoinRequest{Name: name, PublicKey: pub, Endpoint: endpoint}, &out)
	if e != nil {
		return e
	}
	s.ID = out.ID
	s.Token = out.Token
	if !validState(s) {
		return errors.New("invalid enrolment response")
	}
	return core.Save(path, s)
}
func ValidateConfig(s State, c core.Config) error {
	p, e := netip.ParsePrefix(c.Prefix)
	if e != nil || !core.ValidOverlay(c.Prefix) {
		return errors.New("invalid network prefix")
	}
	if !core.ValidNetworkID(c.Network) {
		return errors.New("unexpected network")
	}
	validIP := func(v string) bool {
		a, e := netip.ParseAddr(v)
		return e == nil && a.Is4() && p.Contains(a) && a != p.Addr() && p.Contains(a.Next())
	}
	if err := validateIPv6(c); err != nil {
		return err
	}
	if !validIP(c.IP) {
		return errors.New("invalid assigned address")
	}
	seenIP := map[string]bool{c.IP: true}
	seenKey := map[string]bool{s.PublicKey: true}
	if (!c.Gateway && (c.GatewaySubnet != "" || c.GatewayDNS)) || (c.GatewaySubnet != "" && (!core.ValidSubnet(c.GatewaySubnet) || p.Overlaps(netip.MustParsePrefix(c.GatewaySubnet)))) {
		return errors.New("invalid gateway LAN policy")
	}
	if c.Gateway && c.ViaGateway {
		return errors.New("conflicting gateway roles")
	}
	if c.ViaGateway {
		if len(c.Peers) != 1 || c.Peers[0].Endpoint == "" || (c.Subnet != "" && (!core.ValidSubnet(c.Subnet) || p.Overlaps(netip.MustParsePrefix(c.Subnet)))) || (c.DNS != "" && c.DNS != c.Peers[0].IP) {
			return errors.New("invalid gateway configuration")
		}
	} else if c.Subnet != "" || c.DNS != "" {
		return errors.New("unexpected gateway routes")
	}
	for _, v := range c.Peers {
		if !validIP(v.IP) || !core.ValidKey(v.PublicKey) || !core.ValidEndpoint(v.Endpoint) || seenIP[v.IP] || seenKey[v.PublicKey] {
			return errors.New("invalid or duplicate peer")
		}
		seenIP[v.IP] = true
		seenKey[v.PublicKey] = true
	}
	if c.AccessRestricted {
		if !c.Gateway || c.GatewaySubnet != "" || c.GatewaySubnet6 != "" || c.Discovery || len(c.AccessRules) > 64 {
			return errors.New("invalid restricted gateway policy")
		}
		seen := map[core.AccessGrant]bool{}
		for _, r := range c.AccessRules {
			if r.Source == c.IP || !seenIP[r.Source] || !seenIP[r.Destination] || r.Source == r.Destination || r.Port < 1 || r.Port > 65535 || (r.Protocol != "tcp" && r.Protocol != "udp") || seen[r] {
				return errors.New("invalid access grant")
			}
			if r.Source6 != core.OverlayIPv6(c.Prefix6, r.Source) || r.Destination6 != core.OverlayIPv6(c.Prefix6, r.Destination) {
				return errors.New("invalid IPv6 access grant")
			}
			seen[r] = true
		}
	} else if len(c.AccessRules) > 0 {
		return errors.New("unexpected access grants")
	}
	return nil
}
func render(s State, c core.Config) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nListenPort = %d\n", s.PrivateKey, s.Port)
	for _, p := range c.Peers {
		allowed := p.IP + "/32"
		if p.IP6 != "" {
			allowed += ", " + p.IP6 + "/128"
		}
		if c.ViaGateway {
			allowed = c.Prefix
			if c.Prefix6 != "" {
				allowed += ", " + c.Prefix6
			}
			if c.Subnet6 != "" {
				allowed += ", " + c.Subnet6
			}
			if c.Subnet != "" {
				allowed += ", " + c.Subnet
			}
		}
		fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n", p.PublicKey, allowed)
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "Endpoint = %s\n", p.Endpoint)
		}
	}
	return []byte(b.String())
}
func ip(ctx context.Context, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, "ip", args...)
	b, e := c.Output()
	if e != nil {
		var exitErr *exec.ExitError
		if errors.As(e, &exitErr) {
			if detail := strings.TrimSpace(string(exitErr.Stderr)); detail != "" {
				return nil, fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), e, detail)
			}
		}
		return nil, fmt.Errorf("ip %s: %w", strings.Join(args, " "), e)
	}
	return b, nil
}

type linkInfo struct {
	Name     string `json:"ifname"`
	Alias    string `json:"ifalias"`
	LinkInfo struct {
		Kind string `json:"info_kind"`
	} `json:"linkinfo"`
}

func owned(ctx context.Context, s State) (bool, error) {
	b, e := ip(ctx, "-j", "-d", "link", "show")
	if e != nil {
		return false, e
	}
	var links []linkInfo
	if e = json.Unmarshal(b, &links); e != nil {
		return false, e
	}
	for _, l := range links {
		if l.Name == s.Interface {
			if l.Alias != "tunnelbun:"+s.ID || l.LinkInfo.Kind != "wireguard" {
				return false, errors.New("interface exists but is not owned by this agent")
			}
			return true, nil
		}
	}
	return false, nil
}
func remove(ctx context.Context, s State) error {
	ok, e := owned(ctx, s)
	if e != nil || !ok {
		return e
	}
	_, e = ip(ctx, "link", "del", "dev", s.Interface)
	return e
}
func create(ctx context.Context, s State, c core.Config) error {
	if e := remove(ctx, s); e != nil {
		return e
	}
	if c.Prefix6 != "" {
		if e := checkRoutes6(ctx, c); e != nil {
			return e
		}
	}
	b, e := ip(ctx, "-j", "route", "show", "table", "main")
	if e != nil {
		return e
	}
	var routes []struct {
		Dst string `json:"dst"`
	}
	if e = json.Unmarshal(b, &routes); e != nil {
		return e
	}
	overlay, _ := netip.ParsePrefix(c.Prefix)
	for _, r := range routes {
		if r.Dst == "default" || r.Dst == "" {
			continue
		}
		p, e := netip.ParsePrefix(r.Dst)
		if e != nil {
			a, err := netip.ParseAddr(r.Dst)
			if err != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Bits() != 0 && (overlay.Overlaps(p) || (c.Subnet != "" && netip.MustParsePrefix(c.Subnet).Overlaps(p))) {
			return fmt.Errorf("overlay overlaps existing route %s", r.Dst)
		}
	}
	if _, e = ip(ctx, "link", "add", "dev", s.Interface, "type", "wireguard"); e != nil {
		return e
	}
	ok := false
	defer func() {
		if !ok {
			cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ip(cleanup, "link", "del", "dev", s.Interface)
		}
	}()
	// Configure addresses and keys before bringing the link up. Linux may
	// reject routes through an administratively down interface. Keep the
	// existing overlap checks and remove the new link on any setup failure.
	for _, args := range [][]string{{"link", "set", "dev", s.Interface, "alias", "tunnelbun:" + s.ID}, {"link", "set", "dev", s.Interface, "mtu", "1380"}, {"addr", "add", c.IP + "/32", "dev", s.Interface}} {
		if _, e = ip(ctx, args...); e != nil {
			return e
		}
	}
	if c.IP6 != "" {
		if _, e = ip(ctx, "-6", "addr", "add", c.IP6+"/128", "dev", s.Interface, "nodad"); e != nil {
			return e
		}
	}
	if e = syncconf(ctx, s, c); e != nil {
		return e
	}
	if _, e = ip(ctx, "link", "set", "dev", s.Interface, "up"); e != nil {
		return e
	}
	if _, e = ip(ctx, "route", "add", c.Prefix, "dev", s.Interface); e != nil {
		return e
	}
	if c.Subnet != "" {
		if _, e = ip(ctx, "route", "add", c.Subnet, "dev", s.Interface); e != nil {
			return e
		}
	}
	if c.IP6 != "" {
		if _, e = ip(ctx, "-6", "route", "add", c.Prefix6, "dev", s.Interface); e != nil {
			return e
		}
		if c.Subnet6 != "" {
			if _, e = ip(ctx, "-6", "route", "add", c.Subnet6, "dev", s.Interface); e != nil {
				return e
			}
		}
	}
	ok = true
	return nil
}
func syncconf(ctx context.Context, s State, c core.Config) error {
	cmd := exec.CommandContext(ctx, "wg", "syncconf", s.Interface, "/dev/stdin")
	cmd.Stdin = bytes.NewReader(render(s, c))
	if e := cmd.Run(); e != nil {
		return fmt.Errorf("wg syncconf failed: %w", e)
	}
	return nil
}

// Down deletes only a WireGuard interface marked as belonging to this device.
func Down(ctx context.Context, s State) error {
	if err := remove(ctx, s); err != nil {
		return err
	}
	// Only release the gate once the owned interface is absent, otherwise
	// stale quarantine would obstruct a subsequent unrelated enrollment.
	return removeLease(ctx, s)
}
func Run(ctx context.Context, s State, grace time.Duration, logf func(string, ...any)) error {
	return RunWithFirewall(ctx, s, grace, logf, false, "")
}
func RunWithFirewall(ctx context.Context, s State, grace time.Duration, logf func(string, ...any), firewall bool, lan string) error {
	if grace < 20*time.Second || grace > 24*time.Hour {
		return errors.New("outage grace must be between 20 seconds and 24 hours")
	}
	if !validState(s) {
		return errors.New("invalid state")
	}
	if e := Down(ctx, s); e != nil {
		return e
	}
	leaseCtx, leaseCancel := context.WithTimeout(ctx, 5*time.Second)
	leaseErr := applyLease(leaseCtx, s, 0)
	leaseCancel()
	if leaseErr != nil {
		return leaseErr
	}
	active := false
	var previous []byte
	var assignedIP, assignedPrefix, assignedSubnet, assignedIP6, assignedPrefix6, assignedSubnet6 string
	var last, lastReport, lastDNSAttempt, lastClientRetry time.Time
	var dnsApplied bool
	var dnsKey string
	var previousLAN string
	var stopDiscovery context.CancelFunc
	defer func() {
		if stopDiscovery != nil {
			stopDiscovery()
		}
	}()
	cl, e := controllerHTTP(s)
	if e != nil {
		return e
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if e := applyLease(c, s, 0); e != nil {
			logf("lease quarantine failed: %v", e)
		}
		cancel()
		c, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if e := Down(c, s); e != nil {
			logf("cleanup failed: %v", e)
		}
	}()
	for {
		if ctx.Err() != nil {
			return nil
		}
		var cfg core.Config
		status, e := request(ctx, cl, "GET", s.Server+"/api/v1/nodes/"+s.ID+"/config", s.Token, nil, &cfg)
		if status == 401 || status == 403 {
			return errors.New("device revoked or credential rejected")
		}
		if e == nil {
			e = ValidateConfig(s, cfg)
			if e != nil {
				return fmt.Errorf("invalid controller policy: %w", e)
			}
		}
		if e == nil && active && (cfg.IP != assignedIP || cfg.Prefix != assignedPrefix) {
			return errors.New("assigned network changed; re-enrolment required")
		}
		if e == nil && cfg.Gateway && !firewall {
			sendHealth(ctx, cl, s, cfg, false, false, "Gateway requires managed firewall; run Apply and verify")
			return errors.New("gateway requires -gateway-firewall; run guided setup")
		}
		if e == nil {
			// An interface removed externally must be recreated, even if policy is unchanged.
			if active {
				if exists, err := owned(ctx, s); err != nil || !exists {
					active = false
				}
			}
			c, cancel := context.WithTimeout(ctx, 10*time.Second)
			current, _ := json.Marshal(cfg)
			appliedLAN := lan
			if cfg.Gateway && firewall && (lan == "auto" || lan == "") {
				resolved, err := ResolveLAN(LANHints(s.Interface), cfg.GatewaySubnet, cfg.GatewaySubnet6)
				if err != nil {
					cancel()
					if stopDiscovery != nil {
						stopDiscovery()
						stopDiscovery = nil
					}
					if errDown := Down(ctx, s); errDown != nil {
						return errDown
					}
					active = false
					previous = nil
					sendHealth(ctx, cl, s, cfg, false, false, err.Error())
					logf("gateway degraded: %v", err)
					select {
					case <-ctx.Done():
						return nil
					case <-time.After(5 * time.Second):
						continue
					}
				}
				appliedLAN = resolved
			}
			if cfg.Gateway && firewall && appliedLAN != "" {
				var matching []core.LANHint
				for _, hint := range LANHints(s.Interface) {
					if hint.Interface == appliedLAN {
						matching = append(matching, hint)
					}
				}
				if _, err := ResolveLAN(matching, cfg.GatewaySubnet, cfg.GatewaySubnet6); err != nil {
					cancel()
					if stopDiscovery != nil {
						stopDiscovery()
						stopDiscovery = nil
					}
					if errDown := Down(ctx, s); errDown != nil {
						return errDown
					}
					active = false
					previous = nil
					sendHealth(ctx, cl, s, cfg, false, false, "Selected LAN interface does not match advertised prefixes")
					logf("gateway degraded: %v", err)
					select {
					case <-ctx.Done():
						return nil
					case <-time.After(5 * time.Second):
						continue
					}
				}
			}
			changed := !active || !bytes.Equal(current, previous) || appliedLAN != previousLAN
			if changed {
				if e = applyLease(c, s, 0); e != nil {
					cancel()
					return e
				}
			}
			// Reinstall the dedicated firewall on each successful poll, rather
			// than trusting a potentially stale or externally removed table.
			if firewall {
				if e = applyFirewall(c, s, cfg, appliedLAN); e != nil {
					cancel()
					return fmt.Errorf("gateway firewall: %w", e)
				}
			}
			if !active {
				dnsApplied = false
				lastDNSAttempt = time.Time{}
				e = create(c, s, cfg)
			} else if cfg.Subnet != assignedSubnet || cfg.IP6 != assignedIP6 || cfg.Prefix6 != assignedPrefix6 || cfg.Subnet6 != assignedSubnet6 {
				dnsApplied = false
				lastDNSAttempt = time.Time{}
				e = create(c, s, cfg)
				if e != nil {
					active = false
				}
			} else if !bytes.Equal(current, previous) {
				e = syncconf(c, s, cfg)
			}
			if e == nil {
				e = applyLease(c, s, grace)
			}
			cancel()
			if e != nil {
				return fmt.Errorf("apply tunnel policy: %w", e)
			}
			if e == nil {
				if !active || !bytes.Equal(current, previous) || appliedLAN != previousLAN {
					if stopDiscovery != nil {
						stopDiscovery()
						stopDiscovery = nil
					}
					if cfg.Gateway && cfg.Discovery && firewall && appliedLAN != "" {
						stopDiscovery = startDiscovery(ctx, cl, s, cfg, appliedLAN, logf)
					}
				}
				if !active {
					logf("connected: %s (%s)", cfg.IP, cfg.Network)
				}
				active = true
				// Apply per-link DNS on managed clients and explicitly opted-in gateways.
				wanted := cfg.DNS + "/" + cfg.DNS6
				localGatewayDNS := cfg.Gateway && cfg.GatewayDNS && s.LocalDNSOptIn()
				if localGatewayDNS {
					wanted = cfg.IP + "/" + cfg.IP6
				}
				if (cfg.ViaGateway && cfg.DNS != "") || localGatewayDNS {
					if wanted != dnsKey || !dnsApplied {
						if time.Since(lastDNSAttempt) > 30*time.Second {
							lastDNSAttempt = time.Now()
							dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
							if err := LocalDNS(dctx, s, cfg, false); err != nil {
								logf("local DNS not applied: %v (use tunnelbunctl dns-local to retry)", err)
								dnsApplied = false
							} else {
								dnsApplied = true
								dnsKey = wanted
							}
							dcancel()
						}
					}
				} else if dnsApplied {
					dctx, dcancel := context.WithTimeout(ctx, 3*time.Second)
					_ = LocalDNS(dctx, s, cfg, true)
					dcancel()
					dnsApplied = false
					dnsKey = ""
				}
				assignedIP = cfg.IP
				assignedPrefix = cfg.Prefix
				assignedSubnet = cfg.Subnet
				assignedIP6, assignedPrefix6, assignedSubnet6 = cfg.IP6, cfg.Prefix6, cfg.Subnet6
				previous = current
				previousLAN = appliedLAN
				last = time.Now()
			}
		}
		if status == 200 && time.Since(lastReport) >= 15*time.Second {
			reason := ""
			if e != nil {
				reason = "Tunnel configuration could not be applied"
			}
			sendHealth(ctx, cl, s, cfg, active && e == nil, firewall, reason)
			lastReport = time.Now()
		}
		if e != nil {
			logf("configuration unavailable: %v", e)
			if status == 0 && time.Since(lastClientRetry) > 15*time.Second {
				lastClientRetry = time.Now()
				if next, err := controllerHTTP(s); err == nil {
					cl.CloseIdleConnections()
					cl = next
					if stopDiscovery != nil {
						stopDiscovery()
						stopDiscovery = nil
						previousLAN = ""
					}
				}
			}
			if active && time.Since(last) >= grace {
				c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				e = Down(c, s)
				cancel()
				if e != nil {
					return e
				}
				active = false
				if stopDiscovery != nil {
					stopDiscovery()
					stopDiscovery = nil
				}
				previous = nil
				logf("outage grace expired; tunnel removed")
			}
		}
		t := time.NewTimer(5 * time.Second)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}

// JoinDevice uses the portable browser approval protocol; private keys never leave this host.
func JoinDevice(ctx context.Context, path, server, name, network, endpoint, iface string, port int, show func(tunnelbunclient.Challenge), ca ...[]byte) error {
	if _, e := os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
		return errors.New("state already exists or inaccessible")
	}
	if !validServer(server) || !core.ValidNetworkID(network) || !core.ValidName(name) || !core.ValidEndpoint(endpoint) || !ifaceRE.MatchString(iface) || port < 1 || port > 65535 {
		return errors.New("invalid join settings")
	}
	k, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	raw := k.Bytes()
	raw[0] &= 248
	raw[31] &= 127
	raw[31] |= 64
	s := State{Server: strings.TrimRight(server, "/"), PrivateKey: base64.StdEncoding.EncodeToString(raw), PublicKey: base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), Port: port, Interface: iface}
	if len(ca) > 0 {
		s.CA = ca[0]
	}
	cl, e := tunnelbunclient.NewWithCA(server, s.CA)
	if e != nil {
		return e
	}
	v, e := cl.Begin(ctx, tunnelbunclient.Request{Name: name, PublicKey: s.PublicKey, Network: network, Endpoint: endpoint})
	if e != nil {
		return e
	}
	show(v)
	out, e := cl.Wait(ctx, v)
	if e != nil {
		return e
	}
	s.ID = out.ID
	s.Token = out.Token
	if !validState(s) {
		return errors.New("invalid enrolment response")
	}
	return core.Save(path, s)
}
func FetchConfig(ctx context.Context, s State) (core.Config, error) {
	var c core.Config
	cl, e := controllerHTTP(s)
	if e != nil {
		return c, e
	}
	_, e = request(ctx, cl, "GET", s.Server+"/api/v1/nodes/"+s.ID+"/config", s.Token, nil, &c)
	if e != nil {
		return c, e
	}
	return c, ValidateConfig(s, c)
}
