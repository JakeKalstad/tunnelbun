package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"tunnelbun/internal/buildinfo"
	"tunnelbun/internal/core"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var inventoryName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// Fixed read-only local probes. Never execute controller-provided commands.
func inventoryCommand(ctx context.Context, input []byte, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	// Resolve using fixed system directories rather than the caller's PATH.
	path := ""
	for _, dir := range []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/snap/bin"} {
		candidate := filepath.Join(dir, name)
		if st, e := os.Stat(candidate); e == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 {
			path = candidate
			break
		}
	}
	if path == "" {
		return nil, fmt.Errorf("missing tool %s", name)
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin", "HOME=/root", "DOCKER_HOST=unix:///var/run/docker.sock", "LANG=C"}
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		return nil, e
	}
	if e = cmd.Start(); e != nil {
		return nil, e
	}
	b, e := io.ReadAll(io.LimitReader(pipe, (4<<20)+1))
	if e != nil || len(b) > 4<<20 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("inventory output exceeded limit")
	}
	if e = cmd.Wait(); e != nil {
		return nil, e
	}
	return b, nil
}
func firstLine(b []byte) string {
	v := strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0])
	if len(v) > 96 {
		return "unknown"
	}
	return v
}
func collectInfrastructure(ctx context.Context) core.Infrastructure {
	var h core.Infrastructure
	run := func(n string, args ...string) ([]byte, error) { return inventoryCommand(ctx, nil, n, args...) }
	if b, e := run("docker", "--host", "unix:///var/run/docker.sock", "version", "--format", "{{.Server.Version}}"); e == nil {
		h.Docker = firstLine(b)
		h.DockerReady = true
	} else {
		h.Error = "Local Docker daemon unavailable; install Docker and verify access."
	}
	if b, e := run("k3d", "version"); e == nil {
		h.K3d = firstLine(b)
	}
	if b, e := run("kubectl", "version", "--client", "-o", "json"); e == nil {
		var v struct{ ClientVersion struct{ GitVersion string } }
		if json.Unmarshal(b, &v) == nil {
			h.Kubectl = firstLine([]byte(v.ClientVersion.GitVersion))
		}
	}
	prefixes := map[string]bool{}
	add := func(raw string) {
		if p, e := netip.ParsePrefix(raw); e == nil && p.Addr().Is4() && p.Bits() > 0 && len(prefixes) < 256 {
			prefixes[p.Masked().String()] = true
		} else if a, e := netip.ParseAddr(raw); e == nil && a.Is4() && len(prefixes) < 256 {
			prefixes[netip.PrefixFrom(a, 32).String()] = true
		}
	}
	if b, e := run("ip", "-j", "-4", "route", "show", "table", "all"); e == nil {
		var routes []struct{ Dst string }
		if json.Unmarshal(b, &routes) == nil {
			for _, r := range routes {
				add(r.Dst)
			}
		}
	}
	if h.DockerReady {
		if b, e := run("docker", "network", "ls", "-q"); e == nil {
			ids := strings.Fields(string(b))
			if len(ids) > 128 {
				ids = ids[:128]
			}
			if len(ids) > 0 {
				if b, e := run("docker", append([]string{"network", "inspect"}, ids...)...); e == nil {
					var nets []struct {
						IPAM struct{ Config []struct{ Subnet string } }
					}
					if json.Unmarshal(b, &nets) == nil {
						for _, n := range nets {
							for _, c := range n.IPAM.Config {
								add(c.Subnet)
							}
						}
					}
				}
			}
		}
	}
	for p := range prefixes {
		h.Prefixes = append(h.Prefixes, p)
	}
	if !h.DockerReady || h.K3d == "" {
		return h
	}
	b, e := run("k3d", "cluster", "list", "-o", "json")
	if e != nil {
		h.Error = "k3d cluster inventory failed; check local Docker."
		return h
	}
	var clusters []struct{ Name string }
	if json.Unmarshal(b, &clusters) != nil {
		h.Error = "Unrecognised k3d inventory format."
		return h
	}
	for _, c := range clusters {
		if !inventoryName.MatchString(c.Name) || len(h.Clusters) >= 8 {
			continue
		}
		v := core.ClusterStatus{Name: c.Name}
		if h.Kubectl != "" {
			if cfg, e := run("k3d", "kubeconfig", "get", c.Name); e == nil {
				if data, e := inventoryCommand(ctx, cfg, "kubectl", "--kubeconfig=/dev/stdin", "--request-timeout=4s", "get", "nodes", "-o", "json"); e == nil {
					var nodes struct {
						Items []struct {
							Status struct {
								Conditions []struct{ Type, Status string }
							}
						}
					}
					if json.Unmarshal(data, &nodes) == nil {
						v.APIHealthy = true
						v.Nodes = len(nodes.Items)
						for _, n := range nodes.Items {
							for _, cond := range n.Status.Conditions {
								if cond.Type == "Ready" && cond.Status == "True" {
									v.Ready++
									break
								}
							}
						}
					}
				}
				if v.APIHealthy {
					if data, e := inventoryCommand(ctx, cfg, "kubectl", "--kubeconfig=/dev/stdin", "--request-timeout=4s", "get", "--raw", "/apis/metrics.k8s.io/v1beta1/nodes"); e == nil {
						v.CPUMilli, v.MemoryMiB, v.MetricsKnown = metricsTotals(data)
					}
					if data, e := inventoryCommand(ctx, cfg, "kubectl", "--kubeconfig=/dev/stdin", "--request-timeout=4s", "get", "pods", "-A", "-o", "json"); e == nil {
						var pods struct {
							Items []struct{ Status struct{ Phase string } }
						}
						if json.Unmarshal(data, &pods) == nil {
							v.PodsKnown = true
							v.Pods = len(pods.Items)
							for _, p := range pods.Items {
								if p.Status.Phase == "Running" {
									v.Running++
								}
							}
						}
					}
				}
			}
		}
		h.Clusters = append(h.Clusters, v)
	}
	return h
}
func checkControllerVersion(version string) error {
	if version != buildinfo.String() {
		if version == "" {
			version = "older controller (no version report)"
		}
		return fmt.Errorf("controller version mismatch: controller %s, agent %s; rebuild and restart the controller and upgrade the agent from the same release", version, buildinfo.String())
	}
	return nil
}
func ReportInfrastructure(ctx context.Context, s State) (core.Infrastructure, error) {
	if os.Geteuid() != 0 {
		return core.Infrastructure{}, fmt.Errorf("run sudo tunnelbunctl cluster-report on the trusted cluster host")
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	config, e := FetchConfig(ctx, s)
	if e != nil {
		return core.Infrastructure{}, fmt.Errorf("controller preflight: %w", e)
	}
	if e = checkControllerVersion(config.ControllerVersion); e != nil {
		return core.Infrastructure{}, e
	}
	h := collectInfrastructure(ctx)
	cl, e := controllerHTTP(s)
	if e != nil {
		return h, e
	}
	defer cl.CloseIdleConnections()
	send, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	_, e = request(send, cl, "POST", s.Server+"/api/v1/nodes/"+s.ID+"/infrastructure", s.Token, h, nil)
	return h, e
}

// Kubernetes resource quantities from the Metrics API. Unknown units are
// rejected rather than reporting an invented zero. Return aggregate usage.
func metricsTotals(data []byte) (int64, int64, bool) {
	var v struct {
		Items []struct{ Usage map[string]string }
	}
	if json.Unmarshal(data, &v) != nil || len(v.Items) == 0 {
		return 0, 0, false
	}
	parse := func(raw string, units map[string]float64) (float64, bool) {
		i := 0
		for i < len(raw) && (raw[i] >= '0' && raw[i] <= '9' || raw[i] == '.') {
			i++
		}
		if i == 0 {
			return 0, false
		}
		factor, ok := units[raw[i:]]
		if !ok {
			return 0, false
		}
		n, e := strconv.ParseFloat(raw[:i], 64)
		n *= factor
		return n, e == nil && !math.IsInf(n, 0) && !math.IsNaN(n) && n >= 0 && n <= 1e9
	}
	var cpu, mem float64
	for _, n := range v.Items {
		c, ok := parse(n.Usage["cpu"], map[string]float64{"n": .000001, "u": .001, "m": 1, "": 1000})
		m, ok2 := parse(n.Usage["memory"], map[string]float64{"": 1.0 / (1024 * 1024), "Ki": 1.0 / 1024, "Mi": 1, "Gi": 1024, "Ti": 1024 * 1024})
		if !ok || !ok2 {
			return 0, 0, false
		}
		cpu += c
		mem += m
		if cpu > 1e9 || mem > 1e9 {
			return 0, 0, false
		}
	}
	return int64(math.Ceil(cpu)), int64(math.Ceil(mem)), true
}
