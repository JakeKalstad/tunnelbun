package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"tunnelbun/internal/agent"
	"tunnelbun/internal/buildinfo"
	"tunnelbun/internal/core"
	"tunnelbun/internal/dnsfilter"
	"tunnelbun/pkg/tunnelbunclient"
)

const usage = "tunnelbunctl agent-vpn|join|up|down|version|doctor|wait-tunnel|check-gateway|lan-interface|dns-config|dns-list-update|dns-report|dns-local|inbox|discover|mdns-proxy|mdns-overlay|k3d-proxy|cluster-report|check-host [flags]"

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) < 2 {
		fmt.Println(usage)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	f := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	state := f.String("state", "/var/lib/tunnelbun-agent/node.json", "private state file")
	switch os.Args[1] {
	case "agent-vpn":
		if e := runAgentVPN(os.Args[2:]); e != nil {
			log.Fatal(e)
		}
	case "help", "-h", "--help":
		fmt.Println(usage)
	case "version", "--version":
		fmt.Println("tunnelbunctl", buildinfo.String())
	case "cluster-report":
		f.Parse(os.Args[2:])
		s, e := agent.Load(*state)
		if e != nil {
			log.Fatal(e)
		}
		h, e := agent.ReportInfrastructure(ctx, s)
		if e != nil {
			log.Fatal(e)
		}
		fmt.Printf("Docker: %s; k3d: %s; kubectl: %s; clusters: %d\n", h.Docker, h.K3d, h.Kubectl, len(h.Clusters))
		if h.Error != "" {
			fmt.Println(h.Error)
		}
	case "wait-tunnel":
		timeout := f.Duration("timeout", 35*time.Second, "maximum time to wait for assigned tunnel addresses")
		f.Parse(os.Args[2:])
		if *timeout <= 0 || *timeout > 5*time.Minute {
			log.Fatal("timeout must be positive and at most five minutes")
		}
		s, e := agent.Load(*state)
		if e != nil {
			log.Fatal(e)
		}
		wait, cancel := context.WithTimeout(ctx, *timeout)
		defer cancel()
		for {
			c, e := agent.FetchConfig(wait, s)
			if e == nil && tunnelHasAddresses(s.Interface, c.IP, c.IP6) {
				fmt.Printf("Tunnel ready: %s %s %s\n", s.Interface, c.IP, c.IP6)
				return
			}
			select {
			case <-wait.Done():
				log.Fatalf("tunnel not ready: %s (last controller error: %v)", s.Interface, e)
			case <-time.After(time.Second):
			}
		}
	case "inbox":
		ack := f.String("ack", "", "remove a received message by its ID")
		f.Parse(os.Args[2:])
		s, e := agent.Load(*state)
		if e != nil {
			log.Fatal(e)
		}
		if *ack != "" {
			if e = agent.AcknowledgeInbox(ctx, s, *ack); e != nil {
				log.Fatal(e)
			}
			fmt.Println("Message acknowledged")
			return
		}
		msgs, e := agent.DeviceInbox(ctx, s)
		if e != nil {
			log.Fatal(e)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if e = enc.Encode(msgs); e != nil {
			log.Fatal(e)
		}
	case "doctor":
		f.Parse(os.Args[2:])
		s, e := agent.Load(*state)
		if e != nil {
			log.Fatalf("Agent state unavailable: %v; use Guided setup to install or upgrade", e)
		}
		fmt.Printf("Controller: %s\nInterface: %s\nConfigured UDP port: %d\n", s.Server, s.Interface, s.Port)
		fmt.Printf("Co-located HTTPS verified: %t\n", agent.ControllerLocal(s))
		c, e := agent.FetchConfig(ctx, s)
		controllerErr := e
		if e != nil {
			fmt.Printf("Controller configuration unavailable: %v\nLocal checks continue; verify mDNS and HTTPS listener.\n", e)
		}
		fmt.Printf("Controller version: %s; local agent: %s\n", c.ControllerVersion, buildinfo.String())
		if controllerErr == nil && c.ControllerVersion != buildinfo.String() {
			fmt.Println("WARNING: controller and agent versions differ; run make upgrade and restart the controller.")
		}
		fmt.Printf("Network: %s\nOverlay: %s %s\nGateway: %t\nDNS: %s %s\n", c.Network, c.IP, c.IP6, c.Gateway, c.DNS, c.DNS6)
		if c.Gateway {
			v, e := agent.ResolveLAN(agent.LANHints(s.Interface), c.GatewaySubnet, c.GatewaySubnet6)
			fmt.Printf("Advertised LAN: %s %s; interface: %s (%v)\n", c.GatewaySubnet, c.GatewaySubnet6, v, e)
		}
		for _, v := range agent.LANHints(s.Interface) {
			if core.RecommendedLANInterface(v.Interface) {
				fmt.Printf("LAN candidate: %s %s (%s)\n", v.Interface, v.Address, v.Prefix)
			}
		}
		for _, args := range [][]string{{"ip", "-br", "addr", "show", "dev", s.Interface}, {"wg", "show", s.Interface, "listen-port"}, {"wg", "show", s.Interface, "latest-handshakes"}, {"systemctl", "is-active", "tunnelbun-dns.service"}} {
			cmd := exec.CommandContext(ctx, args[0], args[1:]...)
			b, e := cmd.CombinedOutput()
			fmt.Printf("%s: %s", strings.Join(args, " "), b)
			if e != nil {
				fmt.Printf(" (%v)\n", e)
			}
		}
		if controllerErr != nil {
			os.Exit(1)
		}
	case "dns-local":
		off := f.Bool("off", false, "revert local per-link DNS settings and clear saved gateway preference")
		persist := f.Bool("persist", false, "retain gateway DNS opt-in across agent restarts")
		f.Parse(os.Args[2:])
		s, e := agent.Load(*state)
		if e != nil {
			log.Fatal(e)
		}
		if *off && *persist {
			log.Fatal("choose either -off or -persist")
		}
		var c core.Config
		if !*off {
			c, e = agent.FetchConfig(ctx, s)
			if e != nil {
				log.Fatal(e)
			}
		}
		if *persist && (!c.Gateway || !c.GatewayDNS) {
			log.Fatal("-persist requires an enrolled gateway with DNS enabled")
		}
		if *off {
			if e = s.SetLocalDNSPreference(false); e != nil {
				log.Fatal(e)
			}
		}
		if e = agent.LocalDNS(ctx, s, c, *off); e != nil {
			log.Fatal(e)
		}
		if *persist {
			if e = s.SetLocalDNSPreference(true); e != nil {
				_ = agent.LocalDNS(ctx, s, c, true)
				log.Fatal(e)
			}
			fmt.Println("Gateway DNS preference saved")
		}
		fmt.Println("Local DNS settings updated")
	case "join":
		server := f.String("server", "", "control plane HTTPS URL")
		caPath := f.String("ca", "", "trusted private CA certificate (PEM, obtained from administrator)")
		name, _ := os.Hostname()
		host := f.String("name", name, "device name")
		endpoint := f.String("endpoint", "", "reachable IP:UDP-port (optional)")
		iface := f.String("interface", "bun0", "dedicated WireGuard interface")
		port := f.Int("port", 51820, "local UDP port")
		network := f.String("network", "", "network ID for browser approval (required unless using -token)")
		tokenMode := f.Bool("token", false, "use legacy invitation token")
		f.Parse(os.Args[2:])
		lock, err := core.LockState(*state)
		if err != nil {
			log.Fatal(err)
		}
		defer lock.Close()
		if *state == "/var/lib/tunnelbun-agent/node.json" {
			if _, e := os.Lstat("/var/lib/tunnelbun/node.json"); e == nil {
				log.Fatal("legacy agent state exists; use the dashboard Upgrade existing agent script or explicitly specify -state")
			}
		}
		var ca []byte
		if *caPath != "" {
			var err error
			ca, err = os.ReadFile(*caPath)
			if err != nil {
				log.Fatal(err)
			}
			if len(ca) == 0 || len(ca) > 65536 {
				log.Fatal("invalid CA file size")
			}
		}
		if !*tokenMode {
			if *network == "" {
				log.Fatal("specify -network with an authorised network ID from your Tunnelbun administrator")
			}
			if e := agent.JoinDevice(ctx, *state, *server, *host, *network, *endpoint, *iface, *port, func(v tunnelbunclient.Challenge) {
				if v.VerificationURIComplete != "" {
					fmt.Printf("Open %s to approve this device (code %s)\n", v.VerificationURIComplete, v.UserCode)
				} else {
					fmt.Printf("Open %s and enter %s\n", v.VerificationURI, v.UserCode)
				}
			}, ca); e != nil {
				log.Fatal(e)
			}
			fmt.Println("Enrolled. Start tunnelbunctl up.")
			return
		}
		fmt.Fprint(os.Stderr, "Enrolment token (stdin): ")
		line, e := bufio.NewReader(os.Stdin).ReadString('\n')
		if e != nil && line == "" {
			log.Fatal("could not read token")
		}
		if e = agent.Join(ctx, *state, *server, *host, *endpoint, *iface, strings.TrimSpace(line), *port, ca); e != nil {
			log.Fatal(e)
		}
		fmt.Println("Enrolled. Start tunnelbunctl up.")
	case "k3d-proxy":
		id := f.String("id", "", "expected enrolled device ID")
		ip := f.String("ip", "", "expected overlay IPv4 address")
		port := f.Int("port", 6443, "overlay and loopback Kubernetes API port")
		f.Parse(os.Args[2:])
		s, e := agent.Load(*state)
		if e != nil {
			log.Fatal(e)
		}
		if e = agent.RunK3DProxy(ctx, s, *id, *ip, *port, log.Printf); e != nil {
			log.Fatal(e)
		}
	case "mdns-overlay":
		trust := f.Bool("trust-overlay", false, "permit enrolled peers to query LAN mDNS service metadata")
		f.Parse(os.Args[2:])
		if !*trust {
			log.Fatal("specify -trust-overlay on a trusted discovery-enabled gateway")
		}
		s, e := agent.Load(*state)
		if e != nil {
			log.Fatal(e)
		}
		if e = agent.RunOverlayMDNS(ctx, s, log.Printf); e != nil {
			log.Fatal(e)
		}
	case "mdns-proxy":
		lan := f.String("lan-interface", "", "trusted local LAN interface for mDNS advertisements")
		trust := f.Bool("trust-lan", false, "explicitly permit LAN-visible remote service metadata")
		f.Parse(os.Args[2:])
		if !*trust || *lan == "" {
			log.Fatal("specify -lan-interface and -trust-lan; use only on a trusted LAN")
		}
		s, e := agent.Load(*state)
		if e != nil {
			log.Fatal(e)
		}
		if e = agent.RunMDNSProxy(ctx, s, *lan, log.Printf); e != nil {
			log.Fatal(e)
		}
	case "discover":
		f.Parse(os.Args[2:])
		s, e := agent.Load(*state)
		if e != nil {
			log.Fatal(e)
		}
		r, e := agent.FetchDiscovery(ctx, s)
		if e != nil {
			log.Fatal(e)
		}
		if r.Observed.IsZero() {
			fmt.Println("No recent discovery report; enable gateway LAN discovery.")
			return
		}
		fmt.Println("Last scan:", r.Observed.UTC().Format(time.RFC3339), r.Error)
		for _, v := range r.Services {
			fmt.Printf("%s\t%s\t%s\t%s\t%d\n", v.Protocol, v.Type, v.Name, v.Address, v.Port)
		}
	case "lan-interface":
		f.Parse(os.Args[2:])
		s, e := agent.Load(*state)
		if e != nil {
			log.Fatal(e)
		}
		c, e := agent.FetchConfig(ctx, s)
		if e != nil {
			log.Fatal(e)
		}
		if !c.Gateway {
			log.Fatal("not the selected gateway")
		}
		lan, e := agent.ResolveLAN(agent.LANHints(s.Interface), c.GatewaySubnet, c.GatewaySubnet6)
		if e != nil {
			log.Fatal(e)
		}
		fmt.Println(lan)
	case "check-host":
		expected := f.String("id", "", "expected enrolled host ID")
		ip := f.String("ip", "", "expected overlay address")
		f.Parse(os.Args[2:])
		s, e := agent.Load(*state)
		if e != nil {
			log.Fatal(e)
		}
		if *expected == "" || s.ID != *expected {
			log.Fatal("wrong enrolled host")
		}
		c, e := agent.FetchConfig(ctx, s)
		if e != nil {
			log.Fatal(e)
		}
		if c.IP != *ip {
			log.Fatal("overlay address changed; regenerate setup")
		}
		fmt.Printf("Verified selected host %s (%s)\n", c.IP, c.Network)
	case "check-gateway":
		expected := f.String("id", "", "expected enrolled gateway ID")
		f.Parse(os.Args[2:])
		s, e := agent.Load(*state)
		if e != nil {
			log.Fatal(e)
		}
		if *expected == "" || s.ID != *expected || s.Interface != "bun0" {
			log.Fatal("this is not the selected gateway or it does not use bun0")
		}
		cfg, e := agent.FetchConfig(ctx, s)
		if e != nil {
			log.Fatal(e)
		}
		if !cfg.Gateway {
			log.Fatal("device is not the selected gateway")
		}
		fmt.Printf("Verified selected gateway %s (%s)\n", cfg.IP, cfg.Network)
	case "dns-list-update":
		path := f.String("output", "/etc/tunnelbun/managed-hosts", "managed hosts cache")
		f.Parse(os.Args[2:])
		if e := dnsfilter.UpdateSource(ctx, *path); e != nil {
			log.Fatal(e)
		}
		fmt.Println("Updated", dnsfilter.SourceName)
	case "dns-report":
		source := f.String("source", "/etc/tunnelbun/managed-hosts", "managed hosts cache")
		names := f.Bool("names", false, "include recent domain names in admin dashboard")
		f.Parse(os.Args[2:])
		s, e := agent.Load(*state)
		if e != nil {
			log.Fatal(e)
		}
		r, e := agent.ReportDNS(ctx, s, *source, *names)
		if e != nil {
			log.Fatal(e)
		}
		fmt.Printf("DNS last 5 minutes: %d queries, %d blocked, %d rules\n", r.Queries, r.Blocked, r.Rules)
	case "dns-config":
		source := f.String("source", "", "managed hosts cache")
		logging := f.Bool("log-queries", false, "enable local DNS query logging")
		list := f.String("blocklist", "", "optional local domains/hosts file")
		allow := f.String("allowlist", "", "optional allowlist file")
		upstream := f.String("upstream", "9.9.9.9", "upstream resolver IP")
		f.Parse(os.Args[2:])
		s, e := agent.Load(*state)
		if e != nil {
			log.Fatal(e)
		}
		c, e := agent.FetchConfig(ctx, s)
		if e != nil {
			log.Fatal(e)
		}
		if !c.Gateway || !c.GatewayDNS {
			log.Fatal("DNS is not enabled on this gateway")
		}
		binding := c.IP
		if c.IP6 != "" {
			binding += "," + c.IP6
		}
		// Register the canonical .local name only when the controller has been
		// verified on this gateway's loopback. Keep the issuer unchanged.
		var internalHost string
		if agent.ControllerLocal(s) {
			u, _ := url.Parse(s.Server)
			internalHost = u.Hostname()
			c.DNSAllow = append(c.DNSAllow, internalHost)
		}
		// A .local multicast query cannot cross a phone's WireGuard tunnel.
		// Mirror recent, subnet-validated mDNS host records into unicast DNS.
		var hosts []dnsfilter.DiscoveryHost
		var services []dnsfilter.DNSService
		if c.Discovery {
			report, err := agent.FetchDiscovery(ctx, s)
			if err == nil {
				g := core.Gateway{Subnet: c.GatewaySubnet, Subnet6: c.GatewaySubnet6, Discovery: true}
				u, _ := url.Parse(s.Server)
				hosts = dnsfilter.DiscoveryHosts(report, g, u.Hostname(), time.Now())
				services = dnsfilter.DiscoveryDNSService(report, g, u.Hostname(), time.Now())
				for _, h := range hosts {
					c.DNSAllow = append(c.DNSAllow, h.Name, h.Alias)
				}
			} else {
				log.Print("LAN DNS inventory unavailable; removing discovered hostname records")
			}
		}
		c.DNSAllow = append(c.DNSAllow, "home.arpa")
		for _, app := range c.ApplicationDNS {
			c.DNSAllow = append(c.DNSAllow, app.Name)
		}
		if e = dnsfilter.RenderWithSource(os.Stdout, binding, s.Interface, *upstream, *list, *allow, *source, c.DNSBlock, c.DNSAllow, *logging && !c.ZeroDataRetention); e != nil {
			log.Fatal(e)
		}
		if internalHost != "" {
			if e = dnsfilter.RenderLocalHost(os.Stdout, internalHost, binding); e != nil {
				log.Fatal(e)
			}
		}
		if e = dnsfilter.RenderDiscoveryHosts(os.Stdout, hosts); e != nil {
			log.Fatal(e)
		}
		if e = dnsfilter.RenderApplicationDNS(os.Stdout, c.ApplicationDNS, c.Prefix); e != nil {
			log.Fatal(e)
		}
		if e = dnsfilter.RenderDNSService(os.Stdout, services); e != nil {
			log.Fatal(e)
		}

	case "up":
		firewall := f.Bool("gateway-firewall", false, "manage dedicated nftables forwarding policy")
		lan := f.String("lan-interface", "", "LAN interface for advertised subnet")
		grace := f.Duration("outage-grace", 30*time.Second, "maximum controller outage before kernel mesh lease expires")
		f.Parse(os.Args[2:])
		lock, err := core.LockState(*state)
		if err != nil {
			log.Fatal(err)
		}
		defer lock.Close()
		s, e := agent.Load(*state)
		if e != nil {
			log.Fatal(e)
		}
		if e = agent.RunWithFirewall(ctx, s, *grace, log.Printf, *firewall, *lan); e != nil {
			log.Fatal(e)
		}
	case "down":
		f.Parse(os.Args[2:])
		lock, err := core.LockState(*state)
		if err != nil {
			log.Fatal(err)
		}
		defer lock.Close()
		s, e := agent.Load(*state)
		if e != nil {
			log.Fatal(e)
		}
		if e = agent.Down(ctx, s); e != nil {
			log.Fatal(e)
		}
	default:
		log.Fatal("unknown command; " + usage)
	}
}

func tunnelHasAddresses(name string, addresses ...string) bool {
	iface, e := net.InterfaceByName(name)
	if e != nil || iface.Flags&net.FlagUp == 0 {
		return false
	}
	actual, e := iface.Addrs()
	if e != nil {
		return false
	}
	seen := map[netip.Addr]bool{}
	for _, a := range actual {
		if p, e := netip.ParsePrefix(a.String()); e == nil {
			seen[p.Addr()] = true
		}
	}
	required := 0
	for _, a := range addresses {
		if a == "" {
			continue
		}
		p, e := netip.ParseAddr(a)
		if e != nil || !seen[p] {
			return false
		}
		required++
	}
	return required > 0
}
