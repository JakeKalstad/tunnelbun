package control

import (
	"os/exec"
	"strings"
	"testing"
	"tunnelbun/internal/core"
)

func TestSuggestCIDR(t *testing.T) {
	v := clusterView{}
	d := core.Data{Networks: []core.Network{{ID: "home", Prefix: "10.203.2.0/24"}}}
	used := []string{"10.42.0.0/16", "172.31.240.0/24"}
	suggestCluster(&v, d, used)
	if v.Pods == "" || v.Services == "" || v.Docker == "" || v.Pods == v.Services || validateHostPrefixes(v, used) != nil {
		t.Fatal(v)
	}
	if !clusterToolsReady(core.Infrastructure{Docker: "28.0.1", DockerReady: true, K3d: "k3d version v5.8.3", Kubectl: "v1.35.1"}) {
		t.Fatal("compatible tools rejected")
	}
	if clusterToolsReady(core.Infrastructure{Docker: "27.0", DockerReady: true, K3d: "k3d version v5.8.3", Kubectl: "v1.35.1"}) {
		t.Fatal("old docker accepted")
	}
	if !strings.Contains(firewallHelp("192.168.0.24:8888", true, "https://tunnelbun.local:8443"), "8888 proto udp") {
		t.Fatal("wrong port")
	}
}

func TestOIDCClusterScript(t *testing.T) {
	v := clusterView{Name: "tunnelbun-dev", Pods: "10.42.0.0/16", Services: "10.43.0.0/16", Docker: "172.31.240.0/24", OIDCClients: []string{"kubernetes"}, OIDCClient: "kubernetes", Issuer: "https://tunnelbun.local:8443", OIDCCA: []byte("public-ca"), OIDCAlias: "192.168.0.24"}
	if e := validateOIDC(v); e != nil {
		t.Fatal(e)
	}
	script := clusterScript(v, "10.203.2.1", "test-node", 1, 2, 6443)
	for _, want := range []string{"--kube-apiserver-arg=oidc-client-id=kubernetes@server:*", "--kube-apiserver-arg=oidc-groups-prefix=tunnelbun:@server:*", "192.168.0.24:tunnelbun.local", "issuer-ca.crt:ro@server:*", "${oidc_args[@]}"} {
		if !strings.Contains(script, want) {
			t.Fatal("missing", want)
		}
	}
	cmd := exec.Command("bash", "-n")
	body := strings.SplitN(script, "bash -s <<'TUNNELBUN_K3D_SETUP'\n", 2)
	if len(body) != 2 {
		t.Fatal("missing isolated Bash wrapper")
	}
	cmd.Stdin = strings.NewReader(strings.TrimSuffix(body[1], "TUNNELBUN_K3D_SETUP\n"))
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatal(e, string(out))
	}
	v.OIDCAlias = ""
	if validateOIDC(v) == nil {
		t.Fatal("missing local alias accepted")
	}
	v.OIDCAlias = "127.0.0.1"
	if validateOIDC(v) == nil {
		t.Fatal("loopback accepted")
	}
}
