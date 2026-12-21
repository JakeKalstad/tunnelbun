package control

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"tunnelbun/internal/core"
	"tunnelbun/internal/identity"
)

type setupView struct {
	Step                      string
	Steps                     []wizardStep
	Managed                   []core.Node
	EndpointSuggestions       []string
	DraftSubnet, DraftSubnet6 string
	DraftDNS, DraftDiscovery  bool
	Layout
	Network                                                                   core.Network
	Gateway                                                                   core.Gateway
	GatewayNode                                                               core.Node
	Candidates                                                                []core.Node
	EndpointHints                                                             []string
	Issuer, Endpoint, Name, LAN, Install, GatewayInstall, Finish, Fingerprint string
	PrivateCA, Loopback, Bundles                                              bool
	Readiness                                                                 readiness
	DNSGuide                                                                  dnsGuide
	SuggestedNode                                                             string
	Upgrade                                                                   string
	FirewallHelp                                                              string
	LANHints                                                                  []core.LANHint
}

func sh(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
func (s *Server) bundleReady() bool {
	if s.settings.AgentDownloadDir == "" {
		return false
	}
	for _, arch := range []string{"amd64", "arm64"} {
		f, e := os.Stat(filepath.Join(s.settings.AgentDownloadDir, "tunnelbunctl-linux-"+arch+".tar.gz"))
		if e != nil || !f.Mode().IsRegular() {
			return false
		}
	}
	return true
}
func (s *Server) downloadAgent(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	if name == "ca.crt" && len(s.settings.PrivateCA) > 0 {
		if _, _, ok := s.idp.Auth(r); !ok {
			if browserNavigation(r) {
				http.Redirect(w, r, identity.BrowserLoginURL("/connect", false), http.StatusSeeOther)
			} else {
				fail(w, 403)
			}
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", `attachment; filename="tunnelbun-ca.crt"`)
		w.Write(s.settings.PrivateCA)
		return
	}
	if name != "tunnelbunctl-linux-amd64.tar.gz" && name != "tunnelbunctl-linux-arm64.tar.gz" || s.settings.AgentDownloadDir == "" {
		fail(w, 404)
		return
	}
	f, e := os.Open(filepath.Join(s.settings.AgentDownloadDir, name))
	if e != nil {
		fail(w, 404)
		return
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() {
		fail(w, 404)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Type", "application/gzip")
	http.ServeContent(w, r, name, st.ModTime(), f)
}
func (s *Server) installCommand(network, name, endpoint string, upgrade ...bool) string {
	updating := len(upgrade) > 0 && upgrade[0]
	var b strings.Builder
	b.WriteString("(\nset -eu\n")
	if updating {
		b.WriteString("(sudo test -f /var/lib/tunnelbun-agent/node.json || sudo test -f /var/lib/tunnelbun/node.json) || { echo 'No existing enrolment; use installation instead.' >&2; exit 1; }\n")
	} else {
		b.WriteString("if sudo test -e /var/lib/tunnelbun-agent/node.json || sudo test -e /var/lib/tunnelbun/node.json; then\n  echo 'Already enrolled: use Upgrade existing agent below, or a separate host.' >&2; exit 1\nfi\n")
	}
	b.WriteString("work=$(mktemp -d)\ntrap 'rm -rf \"$work\"' EXIT\n")
	ca := ""
	joinCA := ""
	if len(s.settings.PrivateCA) > 0 {
		fmt.Fprintf(&b, "# Public CA embedded from the authenticated dashboard. Verify fingerprint: %s\nprintf '%%s' %s | base64 -d > \"$work/tunnelbun-ca.crt\"\n", strings.ReplaceAll(strings.ReplaceAll(s.settings.CAFingerprint, "\n", ""), "\r", ""), sh(base64.StdEncoding.EncodeToString(s.settings.PrivateCA)))
		ca = " --cacert \"$work/tunnelbun-ca.crt\""
		joinCA = " -ca \"$work/tunnelbun-ca.crt\""
	}
	origin, _ := url.Parse(s.idp.Issuer)
	b.WriteString("command -v curl >/dev/null || { sudo apt-get update; sudo apt-get install -y curl ca-certificates; }\n")
	if strings.HasSuffix(origin.Hostname(), ".local") {
		fmt.Fprintf(&b, "if ! getent ahosts %s >/dev/null; then\n  sudo apt-get update\n  sudo apt-get install -y libnss-mdns avahi-daemon\n  sudo systemctl enable --now avahi-daemon\n  getent ahosts %s >/dev/null || { echo 'Cannot resolve Tunnelbun; check LAN/mDNS' >&2; exit 1; }\nfi\n", sh(origin.Hostname()), sh(origin.Hostname()))
	}
	b.WriteString("case \"$(uname -m)\" in\n  x86_64) arch=amd64 ;;\n  aarch64|arm64) arch=arm64 ;;\n  *) echo 'Unsupported CPU architecture' >&2; exit 1 ;;\nesac\n")
	noProxy := ""
	if strings.HasSuffix(origin.Hostname(), ".local") {
		noProxy = " --noproxy '*'"
	} else if a, e := netip.ParseAddr(origin.Hostname()); e == nil && a.IsPrivate() {
		noProxy = " --noproxy '*'"
	}
	protocol := "https"
	if strings.HasPrefix(s.idp.Issuer, "http://") {
		protocol = "http"
	}
	fmt.Fprintf(&b, "echo 'Checking controller HTTPS and trust before installation...'\ncurl --fail --silent --show-error --connect-timeout 5 --max-time 15 --proto '=%s'%s%s %s -o /dev/null || { echo 'Cannot reach trusted Tunnelbun HTTPS; verify server URL, CA and LAN access.' >&2; exit 1; }\n", protocol, ca, noProxy, sh(s.idp.Issuer+"/healthz"))
	fmt.Fprintf(&b, "curl --fail --silent --show-error --connect-timeout 5 --max-time 120 --proto '=%s'%s%s %s\"$arch\".tar.gz -o \"$work/agent.tar.gz\"\ntar -xzf \"$work/agent.tar.gz\" -C \"$work\"\n", protocol, ca, noProxy, sh(s.idp.Issuer+"/downloads/tunnelbunctl-linux-"))
	b.WriteString("sudo apt-get update\nsudo apt-get install -y wireguard-tools iproute2 ca-certificates")
	if endpoint != "" {
		b.WriteString(" nftables")
	}
	b.WriteString("\n")
	if updating {
		b.WriteString("if sudo test -e /var/lib/tunnelbun/node.json && sudo test -e /var/lib/tunnelbun-agent/node.json; then echo 'Both legacy and new agent state exist; resolve before upgrading.' >&2; exit 1; fi\nif systemctl is-active --quiet tunnelbunctl.service; then sudo systemctl stop tunnelbunctl.service; fi\nsudo install -d -m 0700 -o root -g root /var/lib/tunnelbun-agent\nif sudo test -f /var/lib/tunnelbun/node.json; then\n  sudo install -m 0600 -o root -g root /var/lib/tunnelbun/node.json /var/lib/tunnelbun-agent/node.json.v9-backup\n  sudo install -m 0600 -o root -g root /var/lib/tunnelbun/node.json /var/lib/tunnelbun-agent/node.json\n  sudo rm /var/lib/tunnelbun/node.json\nfi\nif sudo test -f /etc/systemd/system/tunnelbunctl.service.d/gateway.conf; then\n  sudo sed -i 's|/var/lib/tunnelbun/node.json|/var/lib/tunnelbun-agent/node.json|g' /etc/systemd/system/tunnelbunctl.service.d/gateway.conf\nfi\n")
	} else {
		b.WriteString("sudo install -d -m 0700 -o root -g root /var/lib/tunnelbun-agent\n")
	}
	b.WriteString("sudo install -m 0755 \"$work/tunnelbunctl\" /usr/local/bin/tunnelbunctl\nsudo install -m 0644 \"$work/tunnelbunctl.service\" /etc/systemd/system/tunnelbunctl.service\nsudo install -m 0755 \"$work/tunnelbun-dns-refresh\" /usr/local/sbin/tunnelbun-dns-refresh\nfor unit in tunnelbun-dns.service tunnelbun-dns-refresh.service tunnelbun-dns-refresh.timer tunnelbun-mdns-overlay.service; do\n  sudo install -m 0644 \"$work/$unit\" \"/etc/systemd/system/$unit\"\ndone\n")
	if updating {
		b.WriteString("sudo systemctl daemon-reload\nsudo systemctl restart tunnelbunctl.service\nsudo systemctl is-active tunnelbunctl.service\nif systemctl is-enabled --quiet tunnelbun-dns.service; then sudo systemctl start tunnelbun-dns-refresh.service; sudo systemctl start tunnelbun-dns.service; fi\n)\n")
		return b.String()
	}
	fmt.Fprintf(&b, "sudo tunnelbunctl join -server %s -network %s%s", sh(s.idp.Issuer), sh(network), joinCA)
	if name != "" {
		fmt.Fprintf(&b, " -name %s", sh(name))
	}
	if endpoint != "" {
		a, _ := netip.ParseAddrPort(endpoint)
		fmt.Fprintf(&b, " -endpoint %s -port %d", sh(endpoint), a.Port())
	}
	b.WriteString("\n")
	if endpoint != "" {
		b.WriteString("sudo install -d -m 0755 /etc/systemd/system/tunnelbunctl.service.d\ncat <<'TUNNELBUN_UNIT' | sudo tee /etc/systemd/system/tunnelbunctl.service.d/gateway.conf >/dev/null\n[Service]\nExecStart=\nExecStart=/usr/local/bin/tunnelbunctl up -state /var/lib/tunnelbun-agent/node.json -gateway-firewall -lan-interface auto\nTUNNELBUN_UNIT\n")
	}
	b.WriteString("sudo systemctl daemon-reload\nsudo systemctl enable --now tunnelbunctl.service\n)\n")
	return b.String()
}
func (s *Server) setupGateway(w http.ResponseWriter, r *http.Request) {
	s.renderGatewaySetup(w, r, "", 200, false)
}
func (s *Server) renderGatewaySetup(w http.ResponseWriter, r *http.Request, message string, status int, preserve bool) {
	l := s.layout(r, "Gateway setup", "network")
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	data := s.store.Snapshot()
	id := r.PathValue("id")
	v := setupView{Layout: l, Issuer: s.idp.Issuer, PrivateCA: len(s.settings.PrivateCA) > 0, Fingerprint: s.settings.CAFingerprint, Bundles: s.bundleReady()}
	for _, n := range data.Networks {
		if n.ID == id {
			v.Network = n
			break
		}
	}
	if v.Network.ID == "" {
		fail(w, 404)
		return
	}
	v.EndpointHints = controllerEndpoints(data.Networks)
	v.Gateway = data.Gateways[id]
	v.GatewayNode = data.Nodes[v.Gateway.NodeID]
	v.Readiness = s.readiness(data, v.Network)
	v.DNSGuide = makeDNSGuide(data, v.Network, v.Readiness.Health)
	if v.GatewayNode.ID != "" {
		v.FirewallHelp = firewallHelp(v.GatewayNode.Endpoint, v.Gateway.DNS, v.Issuer)
	}
	if r.URL.Query().Get("gateway_error") == "1" {
		v.Error = "A previous gateway or endpoint save failed. Submit the settings again to see the specific validation error."
	}
	u, _ := url.Parse(v.Issuer)
	v.Loopback = u.Scheme != "https" || u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"
	for _, n := range data.Nodes {
		if n.Network == id && !n.Revoked && !n.Static {
			v.Managed = append(v.Managed, n)
			if n.Endpoint != "" {
				v.Candidates = append(v.Candidates, n)
			}
		}
	}
	sort.Slice(v.Candidates, func(i, j int) bool { return v.Candidates[i].Name < v.Candidates[j].Name })
	v.SuggestedNode = v.Gateway.NodeID
	if v.SuggestedNode == "" && len(v.Candidates) == 1 {
		v.SuggestedNode = v.Candidates[0].ID
	}
	for _, candidate := range v.Managed {
		if candidate.ID == r.URL.Query().Get("candidate") {
			v.SuggestedNode = candidate.ID
		}
	}
	if v.SuggestedNode == "" && len(v.Managed) == 1 {
		v.SuggestedNode = v.Managed[0].ID
	}
	h := s.store.Health(v.SuggestedNode)
	seenLAN := map[string]bool{}
	for _, hint := range h.LAN {
		key := hint.Interface + "/" + hint.Prefix
		if core.RecommendedLANInterface(hint.Interface) && !seenLAN[key] {
			v.LANHints = append(v.LANHints, hint)
			seenLAN[key] = true
		}
	}
	for _, hint := range h.LAN {
		if !core.RecommendedLANInterface(hint.Interface) {
			continue
		}
		if a, e := netip.ParseAddr(hint.Address); e == nil && h.ListenPort > 0 {
			v.EndpointSuggestions = append(v.EndpointSuggestions, netip.AddrPortFrom(a, uint16(h.ListenPort)).String())
		}
	}
	v.DraftSubnet = v.Gateway.Subnet
	v.DraftSubnet6 = v.Gateway.Subnet6
	v.DraftDNS, v.DraftDiscovery = v.Gateway.DNS, v.Gateway.Discovery
	if v.Gateway.NodeID == "" {
		v.DraftDNS = true
	}
	if iface := r.URL.Query().Get("suggest_lan"); validLAN(iface) {
		v4, v6 := []string{}, []string{}
		for _, hint := range v.LANHints {
			if hint.Interface == iface {
				if core.ValidSubnet(hint.Prefix) {
					v4 = append(v4, hint.Prefix)
				} else if core.ValidSubnet6(hint.Prefix) {
					v6 = append(v6, hint.Prefix)
				}
			}
		}
		if len(v4) == 1 {
			v.DraftSubnet = v4[0]
		}
		if len(v6) == 1 {
			v.DraftSubnet6 = v6[0]
		}
		if v.Gateway.NodeID == "" && (v.DraftSubnet != "" || v.DraftSubnet6 != "") {
			v.DraftDiscovery = true
		}
	}
	v.Name = r.URL.Query().Get("name")
	if v.Name == "" {
		v.Name = id + "-gateway"
	}
	v.Endpoint = strings.TrimSpace(r.URL.Query().Get("endpoint"))
	v.LAN = strings.TrimSpace(r.URL.Query().Get("lan"))
	if v.Endpoint != "" && (!core.ValidName(v.Name) || !core.ValidEndpoint(v.Endpoint)) {
		v.Error = "Enter a valid device name and reachable numeric IP:UDP port."
	} else if v.Endpoint != "" && !v.Loopback {
		v.GatewayInstall = s.installCommand(id, v.Name, v.Endpoint)
	}
	if !v.Loopback {
		v.Install = s.installCommand(id, "", "")
		v.Upgrade = s.installCommand(id, "", "", true)
	}
	if v.Gateway.NodeID != "" {
		if v.LAN != "" && !validLAN(v.LAN) {
			v.Error = "LAN interface must be a Linux interface name, different from bun0."
		} else {
			if v.LAN == "" && (v.Gateway.Subnet != "" || v.Gateway.Subnet6 != "") {
				v.LAN = "auto"
			}
			v.Finish = gatewayFinish(v.Gateway.NodeID, v.LAN, v.Gateway.DNS, v.Gateway.Discovery)
		}
	}
	v.Step = gatewayStep(r, v, preserve)
	v.Steps = gatewaySteps(v)
	if message != "" {
		v.Error = message
		if preserve {
			v.DraftSubnet = strings.TrimSpace(r.PostForm.Get("subnet"))
			v.DraftSubnet6 = strings.TrimSpace(r.PostForm.Get("subnet6"))
			v.DraftDNS = r.PostForm.Get("dns") == "1"
			v.DraftDiscovery = r.PostForm.Get("discovery") == "1"
			v.SuggestedNode = r.PostForm.Get("node")
		}
		renderHTML(w, "setup.html", v, status)
		return
	}
	switch r.URL.Query().Get("download") {
	case "install", "gateway", "upgrade":
		script := v.GatewayInstall
		filename := "tunnelbun-enrol.sh"
		if r.URL.Query().Get("download") == "upgrade" {
			script = v.Upgrade
			filename = "tunnelbun-upgrade.sh"
		}
		if r.URL.Query().Get("download") == "gateway" {
			script = v.Finish
			filename = "tunnelbun-gateway.sh"
		}
		if script == "" || !v.Bundles || v.Error != "" {
			fail(w, 400)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
		fmt.Fprint(w, "#!/bin/sh\n", script)
		return
	}
	renderHTML(w, "setup.html", v, 200)
}
func validLAN(s string) bool {
	if len(s) == 0 || len(s) > 15 || s == "bun0" || s == "lo" {
		return false
	}
	for i, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && (c >= '0' && c <= '9' || c == '_' || c == '-')) {
			return false
		}
	}
	return true
}
func gatewayFinish(id, lan string, dns bool, discovery ...bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "(\nset -eu\nsudo tunnelbunctl check-gateway -id %s\nsudo apt-get update\nsudo apt-get install -y nftables", sh(id))
	if len(discovery) > 0 && discovery[0] {
		b.WriteString(" avahi-daemon avahi-utils")
	}
	if dns {
		b.WriteString(" dnsmasq-base")
	}
	b.WriteString("\n")
	if len(discovery) > 0 && discovery[0] {
		b.WriteString("sudo systemctl enable --now avahi-daemon\n")
	}
	if lan == "auto" {
		b.WriteString("lan=$(sudo tunnelbunctl lan-interface)\ntest -n \"$lan\"\nip link show dev \"$lan\" >/dev/null\n")
	} else if lan != "" {
		fmt.Fprintf(&b, "lan=%s\nip link show dev \"$lan\" >/dev/null\n", sh(lan))
	}
	if lan != "" {
		fmt.Fprintf(&b, "printf '%%s\\n' %s | sudo tee /etc/sysctl.d/91-tunnelbun-lan-ra.conf >/dev/null\nsudo sysctl -p /etc/sysctl.d/91-tunnelbun-lan-ra.conf\n", `"net/ipv6/conf/$lan/accept_ra=2"`)
	}
	b.WriteString("sudo install -d -m 0755 /etc/systemd/system/tunnelbunctl.service.d\ncat <<'TUNNELBUN_UNIT' | sudo tee /etc/systemd/system/tunnelbunctl.service.d/gateway.conf >/dev/null\n[Service]\nExecStart=\nExecStart=/usr/local/bin/tunnelbunctl up -state /var/lib/tunnelbun-agent/node.json -gateway-firewall")
	if lan != "" {
		b.WriteString(" -lan-interface " + lan)
	}
	b.WriteString("\nTUNNELBUN_UNIT\nsudo systemctl daemon-reload\nsudo systemctl restart tunnelbunctl.service\n# Wait for the protected tunnel to appear before enabling forwarding.\nfor i in $(seq 1 20); do\n  if ip link show up dev bun0 >/dev/null 2>&1 && ip -4 addr show dev bun0 | grep -q 'inet '; then break; fi\n  sleep 1\ndone\nip link show up dev bun0 | grep -q 'UP'\nip -4 addr show dev bun0 | grep -q 'inet '\nprintf '%s\\n' 'net.ipv4.ip_forward=1' 'net.ipv6.conf.all.forwarding=1' | sudo tee /etc/sysctl.d/90-tunnelbun-forward.conf >/dev/null\nsudo sysctl -p /etc/sysctl.d/90-tunnelbun-forward.conf\n")

	if dns {
		b.WriteString("sudo tunnelbunctl wait-tunnel\nsudo systemctl start tunnelbun-dns-refresh.service\nsudo systemctl enable --now tunnelbun-dns.service tunnelbun-dns-refresh.timer\n")
	} else {
		b.WriteString("sudo systemctl disable --now tunnelbun-dns-refresh.timer tunnelbun-dns.service\n")
	}
	b.WriteString("sudo systemctl is-active tunnelbunctl.service\nsudo wg show bun0\n)\n")
	return b.String()
}

// These are controller-host suggestions only, not observed gateway reachability.
func controllerEndpoints(networks []core.Network) []string {
	ifaces, _ := net.Interfaces()
	var out []string
	seen := map[string]bool{}
	for _, i := range ifaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 || !core.RecommendedLANInterface(i.Name) {
			continue
		}
		addrs, _ := i.Addrs()
		for _, raw := range addrs {
			p, e := netip.ParsePrefix(raw.String())
			if e != nil || !(core.PrivateIPv4(p.Addr()) || (p.Addr().Is6() && !p.Addr().Is4In6() && p.Addr().IsGlobalUnicast() && p.Addr().Zone() == "")) {
				continue
			}
			overlap := false
			for _, n := range networks {
				q, e := netip.ParsePrefix(n.Prefix)
				if (e == nil && q.Contains(p.Addr())) || (n.Prefix6 != "" && netip.MustParsePrefix(n.Prefix6).Contains(p.Addr())) {
					overlap = true
					break
				}
			}
			if overlap {
				continue
			}
			v := netip.AddrPortFrom(p.Addr(), 51820).String()
			if !seen[v] {
				out = append(out, v)
				seen[v] = true
			}
		}
	}
	sort.Strings(out)
	// UDP connect selects the default route without sending a packet.
	if c, e := net.Dial("udp4", "192.0.2.1:9"); e == nil {
		if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
			preferred := net.JoinHostPort(a.IP.String(), "51820")
			for i, v := range out {
				if v == preferred {
					out[0], out[i] = out[i], out[0]
					break
				}
			}
		}
		c.Close()
	}
	return out
}

func firewallHelp(endpoint string, dns bool, issuer string) string {
	_, port, e := net.SplitHostPort(endpoint)
	if e != nil || !core.ValidEndpoint(endpoint) {
		return ""
	}
	u, e := url.Parse(issuer)
	if e != nil {
		return ""
	}
	https := u.Port()
	if https == "" {
		https = "443"
	}
	if _, e := strconv.Atoi(https); e != nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "sudo ufw status verbose\n# WireGuard: restrict to your LAN source if this is LAN-only.\n# sudo ufw allow from YOUR_LAN_CIDR to any port %s proto udp\n# Controller HTTPS over WireGuard:\nsudo ufw allow in on bun0 to any port %s proto tcp\n", port, https)
	if dns {
		b.WriteString("sudo ufw allow in on bun0 to any port 53 proto udp\nsudo ufw allow in on bun0 to any port 53 proto tcp\n")
	}
	return b.String()
}
