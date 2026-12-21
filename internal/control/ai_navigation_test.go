package control

import (
	"net/url"
	"testing"
)

func TestAIDraftRoundTrip(t *testing.T) {
	raw := "model=Qwen%2FQwen3-0.6B&memory=8192&retention=zdr&network=home&reviewed=1&token=secret&connector=old&preview=1"
	link := aiConnectionURL("/gpu-setup", raw, "old", "")
	u, e := url.Parse(link)
	if e != nil {
		t.Fatal(e)
	}
	resume, e := url.Parse(aiResumeURL(u.Query().Get("draft"), "new"))
	if e != nil {
		t.Fatal(e)
	}
	q := resume.Query()
	for k, v := range map[string]string{"model": "Qwen/Qwen3-0.6B", "memory": "8192", "retention": "zdr", "network": "home", "connector": "new", "guided": "1"} {
		if q.Get(k) != v {
			t.Fatalf("%s: %q", k, q.Get(k))
		}
	}
	for _, k := range []string{"token", "reviewed", "preview"} {
		if q.Has(k) {
			t.Fatal("unexpected state", k)
		}
	}
}
func TestPreferredGPUConnector(t *testing.T) {
	clusters := []guidedCluster{{ID: "cpu", Target: "cluster-local"}, {ID: "gpu", Target: "cluster-local", GPU: gpuInventory{State: "reported", Ready: 1, Total: 1, Nodes: 1}}}
	if preferredGPUConnector(clusters, "", "") != "gpu" {
		t.Fatal("GPU not preferred")
	}
	if preferredGPUConnector(clusters, "home", "") != "" {
		t.Fatal("scope ignored")
	}
	clusters = append(clusters, guidedCluster{ID: "other", GPU: clusters[1].GPU})
	if preferredGPUConnector(clusters, "", "") != "" {
		t.Fatal("ambiguous selection")
	}
}
