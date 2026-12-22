package control

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"tunnelbun/internal/core"
)

type clusterHost struct {
	ID, Label, Network, IP string
	Ready                  bool
	Inventory              core.Infrastructure
}
type clusterView struct {
	Inventory               computeInventory
	Local                   bool
	Step                    string
	Steps                   []wizardStep
	ConfigureURL, ScriptURL string
	Network                 string
	Layout
	Hosts                                                                      []clusterHost
	Selected                                                                   core.Infrastructure
	SelectedHost                                                               clusterHost
	Inspect, Remove, RBAC                                                      string
	OIDCClients                                                                []string
	OIDCClient, Issuer, OIDCAlias                                              string
	OIDCCA                                                                     []byte
	Host, Name, Servers, Agents, Port, Pods, Services, Docker, Script, Address string
}

var clusterName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}[a-z0-9]$|^[a-z]$`)

func (s *Server) clusterRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /clusters", s.clusters)
	m.HandleFunc("GET /catalogue", s.cataloguePage)
	m.HandleFunc("GET /gpu-setup", s.gpuSetup)
}
func clusterCIDR(raw string) (netip.Prefix, error) {
	p, e := netip.ParsePrefix(raw)
	if e != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() || p != p.Masked() || p.Bits() < 12 || p.Bits() > 24 {
		return netip.Prefix{}, fmt.Errorf("use a canonical private IPv4 prefix /12–/24")
	}
	last := netip.AddrFrom4(func() [4]byte {
		a := p.Addr().As4()
		for i := p.Bits(); i < 32; i++ {
			a[i/8] |= 1 << uint(7-i%8)
		}
		return a
	}())
	if !last.IsPrivate() {
		return netip.Prefix{}, fmt.Errorf("CIDR must be wholly private")
	}
	return p, nil
}
func validateCluster(v clusterView, d core.Data) (int, int, int, error) {
	if !clusterName.MatchString(v.Name) {
		return 0, 0, 0, fmt.Errorf("cluster name: use 1–32 lowercase letters, digits or hyphens, starting with a letter and ending with a letter or digit")
	}
	a, e := strconv.Atoi(v.Servers)
	b, f := strconv.Atoi(v.Agents)
	p, g := strconv.Atoi(v.Port)
	if e != nil || f != nil || g != nil || a < 1 || a > 3 || a == 2 || b < 0 || b > 8 || p < 1024 || p > 65535 {
		return 0, 0, 0, fmt.Errorf("choose 1 or 3 servers, 0–8 workers and an API port from 1024–65535")
	}
	pods, e := clusterCIDR(v.Pods)
	if e != nil {
		return 0, 0, 0, fmt.Errorf("pod CIDR: %w", e)
	}
	services, e := clusterCIDR(v.Services)
	if e != nil {
		return 0, 0, 0, fmt.Errorf("service CIDR: %w", e)
	}
	docker, e := clusterCIDR(v.Docker)
	if e != nil {
		return 0, 0, 0, fmt.Errorf("Docker subnet: %w", e)
	}
	if pods.Overlaps(docker) || services.Overlaps(docker) {
		return 0, 0, 0, fmt.Errorf("Docker, pod and service CIDRs must not overlap")
	}
	if pods.Overlaps(services) {
		return 0, 0, 0, fmt.Errorf("pod and service CIDRs overlap")
	}
	if (1 << uint(24-pods.Bits())) < a+b {
		return 0, 0, 0, fmt.Errorf("pod CIDR needs at least one /24 per node")
	}
	for _, n := range d.Networks {
		for _, raw := range []string{n.Prefix, d.Gateways[n.ID].Subnet} {
			q, e := netip.ParsePrefix(raw)
			if e == nil && (q.Overlaps(pods) || q.Overlaps(services) || q.Overlaps(docker)) {
				return 0, 0, 0, fmt.Errorf("Docker, pod or service CIDR overlaps %s (%s)", n.Label(), q)
			}
		}
	}
	return a, b, p, nil
}
func clusterScript(v clusterView, ip, id string, a, b, p int) string {
	mode := "mesh"
	if v.Local {
		mode = "local"
	}
	return fmt.Sprintf(`#!/usr/bin/env bash
# Execute in a child Bash even when the whole block is pasted into a terminal.
bash -s <<'TUNNELBUN_K3D_SETUP'
set -Eeuo pipefail
stage='Prerequisite checks'
trap 'rc=$?; if [ "$rc" -ne 0 ]; then printf "\nCluster setup failed during: %%s (exit %%s).\nReview the error above. If creation started, inspect the existing cluster before retrying; no automatic deletion is performed.\n" "$stage" "$rc" >&2; else printf "\nCluster setup complete. Review any warnings above.\n"; fi' EXIT
trap 'printf "Setup error near script line %%s\n" "$LINENO" >&2' ERR
# Run as a trusted Docker-enabled user on the selected enrolled Linux host.
mode=%s
for cmd in docker k3d kubectl ip python3; do
  command -v "$cmd" >/dev/null || { echo "Missing dependency: $cmd" >&2; exit 1; }
done
ip=%s
node=%s
name=%s
pods=%s
services=%s
docker_subnet=%s
port=%d
# Refuse the wrong host or an inactive overlay address.
if [ "$mode" = mesh ]; then
for cmd in sudo systemctl; do command -v "$cmd" >/dev/null || { echo "Missing dependency: $cmd" >&2; exit 1; }; done
ip -4 -o addr show scope global | awk -v expected="$ip" '{split($4,a,"/"); if(a[1]==expected) found=1} END {exit !found}'  || { echo "Expected live Tunnelbun address $ip on this host" >&2; exit 1; }
fi
docker info >/dev/null
k3d_version=$(k3d version)
printf '%%s\n' "$k3d_version" | grep -E '(^|[[:space:]])v?5\.' >/dev/null || { echo "k3d v5 required" >&2; exit 1; }
kubectl version --client >/dev/null
stage='Existing cluster and API port checks'
# Existing cluster check before installing anything.
existing_clusters=$(k3d cluster list -o json)
python3 -c 'import json,sys; clusters=json.load(sys.stdin) or []; sys.exit("Cluster already exists; inspect it or choose a new name" if any(c.get("name")==sys.argv[1] for c in clusters) else 0)' "$name" <<< "$existing_clusters"
# Check local TCP port availability without opening any firewall.
python3 - "$port" <<'PYPORT'
import socket,sys
with socket.socket() as s:
    try: s.bind(('127.0.0.1',int(sys.argv[1])))
    except OSError as e: sys.exit('Local API port is already in use: '+str(e))
PYPORT
stage='Docker version and context checks'
docker_version=$(docker version --format '{{.Server.Version}}')
major=${docker_version%%%%.*}
case "$major" in ''|*[!0-9]*) echo "Cannot verify Docker version" >&2; exit 1;; esac
if [ "$major" -lt 28 ]; then echo "Docker 28 or later required for localhost publishing isolation" >&2; exit 1; fi
case "${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}' "$(docker context show)")}" in
 unix://*) ;;
 *) echo "Use a local Linux Docker daemon, not a remote Docker context" >&2; exit 1;;
esac
stage='Host identity and privileges'
if [ "$mode" = mesh ]; then
sudo -v
sudo /usr/local/bin/tunnelbunctl check-host -id "$node" -ip "$ip"
/usr/local/bin/tunnelbunctl k3d-proxy -h >/dev/null 2>&1 || { echo "Upgrade the installed Tunnelbun agent first (Guided setup or make upgrade)" >&2; exit 1; }
unit="tunnelbun-k3d-$name.service"
if sudo test -e "/etc/systemd/system/$unit"; then echo "Existing proxy unit $unit; remove the existing cluster explicitly first" >&2; exit 1; fi
fi
stage='Network overlap checks'
# Reject overlap with existing on-link/host routes and Docker networks.
python3 - "$pods" "$services" "$docker_subnet" <<'PYTHON'
import ipaddress, json, subprocess, sys
wanted = [ipaddress.ip_network(x) for x in sys.argv[1:]]
routes = json.loads(subprocess.check_output(['ip','-j','-4','route','show','table','all']))
existing = [r['dst'] for r in routes if r.get('dst') and r['dst'] != 'default']
ids = subprocess.check_output(['docker','network','ls','-q'], text=True).split()
if ids:
    for n in json.loads(subprocess.check_output(['docker','network','inspect',*ids])):
        # Docker host/none networks may return IPAM.Config as JSON null.
        existing += [c['Subnet'] for c in ((n.get('IPAM') or {}).get('Config') or []) if c and c.get('Subnet')]
for raw in existing:
    other = ipaddress.ip_network(raw, strict=False)
    if other.version == 4 and any(other.overlaps(n) for n in wanted):
        sys.exit('CIDR conflict with existing host/Docker route: '+raw)
PYTHON
stage='Optional OIDC configuration'
%s
stage='Cluster creation'
# Keep Docker published API on loopback. The host proxy exposes only the mesh interface.
# k3d manages the container network and K3s CNI independently.
k3d cluster create "$name" \
  --servers %d --agents %d \
  "${oidc_args[@]}" \
  --api-port "127.0.0.1:$port" --subnet "$docker_subnet" \
  --k3s-arg "--tls-san=$ip@server:*" \
  --k3s-arg "--cluster-cidr=$pods@server:*" \
  --k3s-arg "--service-cidr=$services@server:*" \
  --kubeconfig-update-default=false --kubeconfig-switch-context=false --wait --timeout 180s
stage='Mesh API proxy installation'
if [ "$mode" = mesh ]; then
# Persist the mesh-only TLS passthrough proxy. No controller Docker access.
sudo tee "/etc/systemd/system/$unit" >/dev/null <<UNIT
[Unit]
Description=Tunnelbun k3d API proxy ($name)
After=tunnelbunctl.service docker.service
PartOf=tunnelbunctl.service
Wants=tunnelbunctl.service docker.service
[Service]
Type=simple
ExecStart=/usr/local/bin/tunnelbunctl k3d-proxy -id $node -ip $ip -port $port
Restart=on-failure
RestartSec=5s
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
sudo systemctl daemon-reload
sudo systemctl enable --now "$unit"
fi
stage='Local kubeconfig and verification'
# Keep the local cluster-admin kubeconfig private on this host.
umask 077
mkdir -p "$HOME/.kube"
config=$(mktemp "$HOME/.kube/tunnelbun-$name.XXXXXX")
k3d kubeconfig get "$name" > "$config"
kubectl --kubeconfig "$config" get nodes -o wide
printf '\nLocal kubeconfig: %%s\n' "$config"
if [ "$mode" = mesh ]; then
printf 'Private mesh API: https://%%s:%%s\n' "$ip" "$port"
sudo systemctl status "$unit" --no-pager || true
printf 'Verify the remote API from another mesh peer; local kubeconfig remains on loopback.\n'
else
printf 'Local API: https://127.0.0.1:%%s (no mesh or LAN listener)\n' "$port"
fi
printf '\nNext: open Tunnelbun Applications and register a connector. In your Tunnelbun checkout run:\n'
printf 'export KUBECONFIG=%%q\n' "$config"
printf 'Then run the connection-specific command shown in Applications. Select context k3d-%%s.\n' "$name"
# Compare the actual client/server minor versions after creation.
kubectl --kubeconfig "$config" version -o json | python3 -c 'import json,sys; v=json.load(sys.stdin); minor=lambda x:int("".join(c for c in x["minor"] if c.isdigit())); print("kubectl version skew OK" if v["clientVersion"]["major"]==v["serverVersion"]["major"] and abs(minor(v["clientVersion"])-minor(v["serverVersion"]))<=1 else "WARNING: install a kubectl version within one minor of the server")' || echo 'Could not verify Kubernetes client/server versions'
if [ "$mode" = mesh ]; then sudo /usr/local/bin/tunnelbunctl cluster-report || echo 'Inventory upload unavailable; run sudo tunnelbunctl cluster-report after upgrading the agent.'; fi
TUNNELBUN_K3D_SETUP
`, sh(mode), sh(ip), sh(id), sh(v.Name), sh(v.Pods), sh(v.Services), sh(v.Docker), p, oidcSetup(v), a, b)
}
func (s *Server) clusters(w http.ResponseWriter, r *http.Request) {
	l := s.layout(r, "Kubernetes", "clusters")
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	d := s.store.Snapshot()
	v := clusterView{Layout: l, Name: "tunnelbun-dev", Servers: "1", Agents: "2", Port: "6443", Pods: "10.42.0.0/16", Services: "10.43.0.0/16", Docker: "172.31.240.0/24"}
	network := r.URL.Query().Get("network")
	if network != "" && !s.networkExists(network) {
		fail(w, 404)
		return
	}
	v.Network = network
	if network == "" && r.URL.Query().Get("host") == "" {
		v.Inventory = s.computeView(r)
	}
	v.Issuer = s.idp.Issuer
	for _, c := range s.idp.Store.Snapshot().Clients {
		if c.Public {
			v.OIDCClients = append(v.OIDCClients, c.ID)
		}
	}
	for _, n := range d.Nodes {
		if !n.Static && !n.Revoked && (network == "" || n.Network == network) {
			h := s.store.Health(n.ID)
			v.Hosts = append(v.Hosts, clusterHost{n.ID, n.Name, n.Network, n.IP, h.Tunnel && h.Error == "", s.store.Infrastructure(n.ID)})
		}
	}
	sort.Slice(v.Hosts, func(i, j int) bool { return v.Hosts[i].Label < v.Hosts[j].Label })
	q := r.URL.Query()
	if q.Get("host") == "local" {
		v.Local = true
		v.Host = "local"
		v.Agents = "0"
		v.SelectedHost = clusterHost{ID: "local", Label: "This Linux machine", IP: "127.0.0.1"}
		suggestCluster(&v, d, nil)
		for k, p := range map[string]*string{"name": &v.Name, "servers": &v.Servers, "agents": &v.Agents, "port": &v.Port, "pods": &v.Pods, "services": &v.Services, "docker": &v.Docker} {
			if q.Has(k) && q.Get("suggest") != "1" {
				*p = q.Get(k)
			}
		}
		if q.Get("generate") == "1" || q.Get("download") == "1" {
			a, b, p, e := validateCluster(v, d)
			if e != nil {
				v.Error = e.Error()
			} else {
				v.Address = fmt.Sprintf("https://127.0.0.1:%d", p)
				v.Script = clusterScript(v, "127.0.0.1", "local", a, b, p)
			}
		}
	} else if q.Get("host") != "" {
		v.Host = q.Get("host")
		if network != "" && d.Nodes[v.Host].Network != network {
			fail(w, 404)
			return
		}
		v.Selected = s.store.Infrastructure(v.Host)
		v.OIDCClient = q.Get("oidc_client")
		v.OIDCAlias = q.Get("oidc_alias")
		v.OIDCCA = s.settings.PrivateCA
		for _, h := range v.Hosts {
			if h.ID == v.Host {
				v.SelectedHost = h
			}
		}
		if q.Get("name") == "" || q.Get("suggest") == "1" {
			suggestCluster(&v, d, v.Selected.Prefixes)
		}
		for k, p := range map[string]*string{"name": &v.Name, "servers": &v.Servers, "agents": &v.Agents, "port": &v.Port, "pods": &v.Pods, "services": &v.Services, "docker": &v.Docker} {
			if q.Has(k) && q.Get("suggest") != "1" {
				*p = q.Get(k)
			}
		}
		host, ok := d.Nodes[v.Host]
		a, b, p, e := validateCluster(v, d)
		if e == nil {
			e = validateHostPrefixes(v, v.Selected.Prefixes)
		}
		if e == nil && v.OIDCClient != "" {
			e = validateOIDC(v)
		}
		if q.Get("generate") != "1" && q.Get("download") != "1" && (q.Get("step") == "configure" || e == nil && !q.Has("name")) {
			v.prepareWizard(q)
			renderHTML(w, "clusters.html", v, 200)
			return
		}
		switch {
		case !ok || host.Static || host.Revoked:
			v.Error = "Select an active managed Linux host."
		case e != nil:
			v.Error = e.Error()
		case !v.Selected.Observed.IsZero() && !clusterToolsReady(v.Selected):
			v.Error = "Cluster prerequisites are missing or incompatible. Follow the host checks below, then submit a fresh report."
		case !s.store.Health(host.ID).Tunnel || s.store.Health(host.ID).Error != "":
			v.Error = "The selected host has no healthy recent tunnel report. Run tunnelbunctl doctor and refresh."
		default:
			v.Address = fmt.Sprintf("https://%s:%d", host.IP, p)
			v.Script = clusterScript(v, host.IP, host.ID, a, b, p)
			v.Inspect = clusterInspect(v.Name)
			v.Remove = clusterRemove(v.Name, host.ID, host.IP)
			v.RBAC = clusterRBAC(v.Name, host.Network)
		}
	}
	if v.Script != "" && q.Get("download") == "1" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="tunnelbun-k3d.sh"`)
		w.Write([]byte(v.Script))
		return
	}
	v.prepareWizard(q)
	renderHTML(w, "clusters.html", v, 200)
}

func (s *Server) infrastructureAPI(w http.ResponseWriter, r *http.Request) {
	token := bearer(r)
	if token == "" {
		fail(w, 401)
		return
	}
	var h core.Infrastructure
	if !decode(r, &h) {
		fail(w, 400)
		return
	}
	if e := s.reconcileAccess(); e != nil {
		apiError(w, e)
		return
	}
	if e := s.store.ReportInfrastructure(r.PathValue("id"), token, h); e != nil {
		apiError(w, e)
		return
	}
	writeJSON(w, map[string]bool{"OK": true})
}

func clusterToolsReady(h core.Infrastructure) bool {
	major, err := strconv.Atoi(strings.Split(h.Docker, ".")[0])
	return h.DockerReady && err == nil && major >= 28 && regexp.MustCompile(`(^|\s)v?5\.`).MatchString(h.K3d) && h.Kubectl != ""
}
func validateHostPrefixes(v clusterView, prefixes []string) error {
	for _, raw := range prefixes {
		p, e := netip.ParsePrefix(raw)
		if e != nil {
			continue
		}
		for _, wanted := range []string{v.Pods, v.Services, v.Docker} {
			w, e := netip.ParsePrefix(wanted)
			if e == nil && p.Overlaps(w) {
				return fmt.Errorf("%s overlaps reported host or Docker prefix %s; select another range", wanted, p)
			}
		}
	}
	return nil
}
func suggestCluster(v *clusterView, d core.Data, prefixes []string) {
	used := append([]string(nil), prefixes...)
	for _, n := range d.Networks {
		used = append(used, n.Prefix, d.Gateways[n.ID].Subnet)
	}
	choose := func(candidates []string) string {
		for _, raw := range candidates {
			p, _ := netip.ParsePrefix(raw)
			ok := true
			for _, x := range used {
				if q, e := netip.ParsePrefix(x); e == nil && p.Overlaps(q) {
					ok = false
					break
				}
			}
			if ok {
				used = append(used, raw)
				return raw
			}
		}
		return ""
	}
	var large, small []string
	large = append(large, "10.42.0.0/16", "10.43.0.0/16")
	for i := 40; i < 200; i++ {
		large = append(large, fmt.Sprintf("10.%d.0.0/16", i))
	}
	for i := 31; i >= 16; i-- {
		for j := 240; j < 256; j++ {
			small = append(small, fmt.Sprintf("172.%d.%d.0/24", i, j))
		}
	}
	v.Pods = choose(large)
	v.Services = choose(large)
	v.Docker = choose(small)
}
func clusterInspect(name string) string {
	return fmt.Sprintf(`(
set -eu
umask 077
cfg=$(mktemp)
trap 'rm -f "$cfg"' EXIT
k3d kubeconfig get %s > "$cfg"
kubectl --kubeconfig "$cfg" get nodes -o wide
kubectl --kubeconfig "$cfg" get deployments,pods,services -A
kubectl --kubeconfig "$cfg" top nodes || true
kubectl --kubeconfig "$cfg" top pods -A || true
sudo tunnelbunctl cluster-report
)`, sh(name))
}
func clusterRemove(name, id, ip string) string {
	return fmt.Sprintf(`(
set -eu
name=%s
read -r -p "Type DELETE-$name to remove this cluster and its workloads: " confirm
[ "$confirm" = "DELETE-$name" ] || exit 1
sudo /usr/local/bin/tunnelbunctl check-host -id %s -ip %s
sudo systemctl disable --now "tunnelbun-k3d-$name.service" 2>/dev/null || true
k3d cluster delete "$name" || { echo 'Cluster deletion failed; proxy may be stopped. Inspect the cluster.' >&2; exit 1; }
sudo rm -f "/etc/systemd/system/tunnelbun-k3d-$name.service" "/etc/tunnelbun/k3d-$name-oidc-ca.crt"
sudo systemctl daemon-reload
sudo tunnelbunctl cluster-report
)`, sh(name), sh(id), sh(ip))
}
func clusterRBAC(name, network string) string {
	return fmt.Sprintf(`(
set -eu
# Only after configuring OIDC on the API server. Review this read-only grant.
# Every current member of the mesh group can read most cluster resources.
umask 077
cfg=$(mktemp)
trap 'rm -f "$cfg"' EXIT
k3d kubeconfig get %s > "$cfg"
kubectl --kubeconfig "$cfg" create clusterrolebinding tunnelbun-readers --clusterrole=view --group=%s --dry-run=client -o yaml
)`, sh(name), sh("tunnelbun:tunnelbun-"+network))
}

func validateOIDC(v clusterView) error {
	u, e := url.Parse(v.Issuer)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" {
		return fmt.Errorf("OIDC requires a trusted HTTPS issuer")
	}
	found := false
	for _, c := range v.OIDCClients {
		if c == v.OIDCClient {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("select a registered public OIDC client")
	}
	if strings.HasSuffix(strings.ToLower(u.Hostname()), ".local") && v.OIDCAlias == "" {
		return fmt.Errorf("a .local issuer needs an explicit controller address reachable from the k3d containers")
	}
	if v.OIDCAlias != "" {
		a, e := netip.ParseAddr(v.OIDCAlias)
		if e != nil || !a.Is4() || !a.IsGlobalUnicast() || !a.IsPrivate() {
			return fmt.Errorf("issuer host alias must be a private IPv4 address")
		}
		if _, e := netip.ParseAddr(u.Hostname()); e == nil {
			return fmt.Errorf("an issuer specified by IP does not need a hostname alias")
		}
	}
	return nil
}
func oidcSetup(v clusterView) string {
	if v.OIDCClient == "" {
		return "oidc_args=()"
	}
	u, _ := url.Parse(v.Issuer)
	port := u.Port()
	if port == "" {
		port = "443"
	}
	var b strings.Builder
	b.WriteString("# Configure OIDC for new server containers. No RBAC grant is automatic.\noidc_args=()\noidc_curl=()\ncommand -v curl >/dev/null || { echo 'Install curl first' >&2; exit 1; }\n")
	for _, flag := range []string{"oidc-issuer-url=" + v.Issuer, "oidc-client-id=" + v.OIDCClient, "oidc-username-claim=sub", "oidc-username-prefix=tunnelbun:", "oidc-groups-claim=groups", "oidc-groups-prefix=tunnelbun:"} {
		fmt.Fprintf(&b, "oidc_args+=(--k3s-arg %s)\n", sh("--kube-apiserver-arg="+flag+"@server:*"))
	}
	if v.OIDCAlias != "" {
		fmt.Fprintf(&b, "oidc_args+=(--host-alias %s)\noidc_curl+=(--resolve %s)\n", sh(v.OIDCAlias+":"+u.Hostname()), sh(u.Hostname()+":"+port+":"+v.OIDCAlias))
	}
	if len(v.OIDCCA) > 0 {
		fmt.Fprintf(&b, "sudo install -d -m 0750 /etc/tunnelbun\nca=/etc/tunnelbun/k3d-$name-oidc-ca.crt\nprintf '%%s' %s | base64 -d | sudo tee \"$ca\" >/dev/null\nsudo chmod 0644 \"$ca\"\noidc_args+=(--volume \"$ca:/etc/tunnelbun/issuer-ca.crt:ro@server:*\" --k3s-arg '--kube-apiserver-arg=oidc-ca-file=/etc/tunnelbun/issuer-ca.crt@server:*')\noidc_curl+=(--cacert \"$ca\")\n", sh(base64.StdEncoding.EncodeToString(v.OIDCCA)))
	}
	fmt.Fprintf(&b, "curl --fail --silent --show-error --max-time 10 \"${oidc_curl[@]}\" %s | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v[\"issuer\"]==sys.argv[1], \"issuer mismatch\"' %s\n# This validates host reachability; verify issuer access from containers after creation.\n", sh(v.Issuer+"/.well-known/openid-configuration"), sh(v.Issuer))
	return b.String()
}
