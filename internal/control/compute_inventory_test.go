package control

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestComputeInventoryTemplates(t *testing.T) {
	v := computeInventory{Connectors: []appConnector{{ID: "gpu-id", Name: "GPU laptop", Fresh: true, Healthy: true, Apps: []appReport{{Name: "db", Preset: "postgres", Ready: 1, Replicas: 1}}}}, Workspaces: []computeWorkspace{{Connector: "gpu-id", Cluster: "GPU laptop", Namespace: "ai-test", Model: "Qwen/test", Watch: aiWatch{Seen: time.Now(), Status: aiStatus{Phase: "ready"}}}}, Presets: appPresets}
	v.Clusters = groupComputeClusters(v.Connectors)
	for name, want := range map[string][]string{"compute-clusters": {"GPU laptop", "connector=gpu-id"}, "compute-workspaces": {"ai-test", "Qwen/test", "manage=ai-test"}, "compute-apps": {"db", "#app-db"}, "catalogue.html": {"Pipkin + vLLM", "PostgreSQL", "gpu-id"}} {
		var b bytes.Buffer
		if err := templates.ExecuteTemplate(&b, name, v); err != nil {
			t.Fatal(name, err)
		}
		for _, s := range want {
			if !strings.Contains(b.String(), s) {
				t.Fatalf("%s missing %q", name, s)
			}
		}
	}
	v.ZDR = true
	var b bytes.Buffer
	if err := templates.ExecuteTemplate(&b, "catalogue.html", v); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "Configure PostgreSQL") {
		t.Fatal("generic deployment offered under ZDR")
	}
}

func TestGroupComputeClusters(t *testing.T) {
	a := appConnector{ID: "a", Name: "same", Fresh: true, Healthy: true, Diagnostic: appDiagnostic{ClusterUID: "12345678-1234-1234-1234-123456789abc"}}
	b := a
	b.ID = "b"
	if g := groupComputeClusters([]appConnector{a, b}); len(g) != 1 || len(g[0].Connections) != 2 {
		t.Fatal(g)
	}
	b.Fresh = false
	if len(groupComputeClusters([]appConnector{a, b})) != 2 {
		t.Fatal("stale identity grouped")
	}
	b.Fresh = true
	b.Diagnostic.ClusterUID = ""
	if len(groupComputeClusters([]appConnector{a, b})) != 2 {
		t.Fatal("unverified identity grouped")
	}
}
