package control

import (
	"fmt"
	"net/http"
	"sort"
	"time"
)

// Inventory is a projection of existing connector and workspace identities.
// It grants no additional Kubernetes authority and includes offline registrations.
type computeWorkspace struct {
	Connector, Cluster, Namespace, Model string
	Watch                                aiWatch
	LocalURL, RemovalCommand             string
	CanStop                              bool
}
type computeInventory struct {
	Layout
	Connectors []appConnector
	Clusters   []computeCluster
	Workspaces []computeWorkspace
	Presets    []appPreset
	ZDR        bool
}

func (s *Server) computeView(r *http.Request) computeInventory {
	return s.computeFromApplications(s.applicationView(r))
}
func (s *Server) computeFromApplications(a appView) computeInventory {
	v := computeInventory{Layout: a.Layout, Connectors: append([]appConnector(nil), a.Connectors...), Presets: a.Presets, ZDR: a.ZDR}
	d := s.store.Snapshot()
	for i := range v.Connectors {
		c := &v.Connectors[i]
		if n, ok := meshNode(d, c.MeshNode, c.MeshIP); ok && c.Fresh && c.Healthy && !c.Revoked {
			c.HostName = n.Name
		}
		c.Apps = append([]appReport(nil), c.Apps...)
		for j := range c.Apps {
			app := &c.Apps[j]
			app.Mesh = nil
			if p, ok := c.Publications[app.Name]; ok && !v.ZDR && meshApp(*c, p) && c.MeshReady[p.ID] && time.Since(c.Seen) < meshLeaseSeconds*time.Second && len(meshAllowed(d, p)) > 0 {
				app.Mesh = &meshDisplay{p.DNS, p.IP, p.Port, len(meshAllowed(d, p)), true}
			}
		}
		if c.Revoked {
			continue
		}
		h, ok := d.ExecutionHosts[c.ID]
		if !ok || h.Revoked {
			continue
		}
		for _, ns := range h.AIWorkspaces {
			w := computeWorkspace{Connector: c.ID, Cluster: c.Name, Namespace: ns, Watch: c.AIWatches[ns]}
			w.RemovalCommand = c.WorkspaceRemoval(ns)
			w.CanStop = c.Fresh && c.Healthy && c.AIJob == nil && w.Watch.Fresh() && w.Watch.Status.Phase != "unavailable" && w.Watch.Status.Phase != "permission_denied" && w.Watch.Status.Phase != "empty"
			if !c.Fresh || !c.Healthy {
				w.Watch = aiWatch{Namespace: ns}
			}
			if p, ok := h.AIPlans[ns]; ok && p.Valid() {
				w.Model = p.Model
			}
			if w.Watch.Fresh() && w.Watch.Status.Phase == "ready" {
				w.LocalURL = "http://127.0.0.1:8787"
			}
			v.Workspaces = append(v.Workspaces, w)
		}
	}
	v.Clusters = groupComputeClusters(v.Connectors)
	sort.Slice(v.Workspaces, func(i, j int) bool {
		a, b := v.Workspaces[i], v.Workspaces[j]
		if a.Cluster != b.Cluster {
			return a.Cluster < b.Cluster
		}
		if a.Connector != b.Connector {
			return a.Connector < b.Connector
		}
		return a.Namespace < b.Namespace
	})
	return v
}
func (s *Server) cataloguePage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	v := s.computeView(r)
	v.Layout = s.layout(r, "App catalogue", "catalogue")
	renderHTML(w, "catalogue.html", v, 200)
}

// Group only authenticated, healthy reports with a locally observed cluster UID.
// Never merge connector credentials, namespace authority or lifecycle operations.
type computeCluster struct {
	Name        string
	Connections []appConnector
}

func groupComputeClusters(cs []appConnector) []computeCluster {
	groups := []computeCluster{}
	keys := map[string]int{}
	for _, c := range cs {
		key := "connector:" + c.ID
		if !c.Revoked && c.Fresh && c.Healthy && c.Diagnostic.ClusterUID != "" {
			key = "cluster:" + c.Diagnostic.ClusterUID
		}
		i, ok := keys[key]
		if !ok {
			i = len(groups)
			keys[key] = i
			groups = append(groups, computeCluster{Name: c.Name})
		}
		groups[i].Connections = append(groups[i].Connections, c)
	}
	return groups
}
func (c appConnector) BrowserURL(a appReport) string {
	if a.Preset != "nginx" || a.Mesh == nil || !a.Mesh.Ready {
		return ""
	}
	return fmt.Sprintf("http://%s:%d", a.Mesh.IP, a.Mesh.Port)
}
