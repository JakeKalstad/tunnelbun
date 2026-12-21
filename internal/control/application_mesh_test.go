package control

import (
	"testing"
	"tunnelbun/internal/core"
)

func TestApplicationMeshPolicy(t *testing.T) {
	d := core.Data{Nodes: map[string]core.Node{
		"h": {ID: "h", Network: "home", IP: "10.2.0.1"},
		"a": {ID: "a", Network: "home", IP: "10.2.0.2"},
		"b": {ID: "b", Network: "home", IP: "10.2.0.3"},
		"x": {ID: "x", Network: "other", IP: "10.3.0.1"},
	}, AccessPolicies: map[string]core.AccessPolicy{"home": {Restricted: true, Rules: []core.AccessRule{{Source: "a", Destination: "h", Protocol: "tcp", Port: 5432}}}}}
	p := meshPublication{ID: "lease", Name: "db", UID: "uid", Node: "h", Network: "home", IP: "10.2.0.1", Port: 5432, Target: 5432, Devices: []string{"a", "b", "x"}}
	c := appConnector{MeshNode: "h", MeshIP: "10.2.0.1", Fresh: true, Healthy: true, Apps: []appReport{{Name: "db", UID: "uid", Port: 5432, Ready: 1, Replicas: 1, Service: true}}, Publications: map[string]meshPublication{"db": p}}
	l := meshLeases(d, c, false)
	if len(l) != 1 || len(l[0].Allow) != 1 || l[0].Allow[0] != "10.2.0.2" {
		t.Fatal(l)
	}
	if len(meshLeases(d, c, true)) != 0 {
		t.Fatal("ZDR allowed lease")
	}
	c.Fresh = false
	if len(meshLeases(d, c, false)) != 0 {
		t.Fatal("stale connector allowed lease")
	}
	c.Fresh = true
	c.Apps[0].UID = "new"
	if len(meshLeases(d, c, false)) != 0 {
		t.Fatal("replacement deployment inherited lease")
	}
	c.Apps[0].UID = "uid"
	c.MeshIP = "10.2.0.2"
	if len(meshLeases(d, c, false)) != 0 {
		t.Fatal("changed host inherited lease")
	}
}
