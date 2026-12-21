package control

import (
	"net/http"
	"net/url"
)

type gpuInventory struct {
	State string `json:"state"`
	Total int    `json:"total,omitempty"`
	Ready int    `json:"ready,omitempty"`
	Nodes int    `json:"nodes,omitempty"`
}

func (g gpuInventory) Valid() bool {
	switch g.State {
	case "", "permission", "unavailable":
		return g.Total == 0 && g.Ready == 0 && g.Nodes == 0
	case "reported":
		return g.Total >= 0 && g.Total <= 16384 && g.Ready >= 0 && g.Ready <= g.Total &&
			g.Nodes >= 0 && g.Nodes <= 256 && g.Nodes <= g.Ready && (g.Ready == 0) == (g.Nodes == 0)
	}
	return false
}
func (g gpuInventory) Known() bool   { return g.State == "reported" }
func (g gpuInventory) Blocked() bool { return g.Known() && g.Ready == 0 }
func (g gpuInventory) Message() string {
	switch g.State {
	case "reported":
		if g.Ready > 0 {
			return "GPU resources registered on ready, uncordoned nodes. Workload scheduling and CUDA still need verification."
		}
		if g.Total > 0 {
			return "GPU resources exist, but their nodes are not ready or are cordoned. Inspect node health."
		}
		return "No NVIDIA GPU is registered in Kubernetes. Check the node runtime and device plugin, or create a separate GPU cluster."
	case "permission":
		return "GPU inventory is optional. Enable read-only node reporting to see readiness here."
	case "unavailable":
		return "GPU inventory could not be verified. Run the local checks below."
	default:
		return "No GPU report yet. Update the connector and enable GPU reporting."
	}
}

type gpuSetupView struct {
	Layout
	Clusters                                            []guidedCluster
	Selected                                            guidedCluster
	AIIntent                                            bool
	Draft                                               string
	Connector, InspectCommand, ReportCommand, ReturnURL string
	LocalSetupURL                                       string
}

func (s *Server) gpuSetup(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	v := gpuSetupView{Layout: s.layout(r, "GPU setup", "clusters"), Clusters: s.guidedClusters(s.store.Snapshot()), Connector: r.URL.Query().Get("connector")}
	v.Draft = aiDraft(r.URL.Query().Get("draft")).Encode()
	v.AIIntent = r.URL.Query().Get("intent") == "private-ai"
	if v.AIIntent {
		v.Layout = s.layout(r, "GPU setup", "ai-quickstart")
	}
	if v.Connector == "" && len(v.Clusters) == 1 {
		v.Connector = v.Clusters[0].ID
	}
	for _, c := range v.Clusters {
		if c.ID == v.Connector {
			v.Selected = c
			base := "python3 deploy/gpu-setup.py --context " + sh(c.Context) + " --endpoint " + sh(c.Endpoint) + " --namespace " + sh(c.Namespace)
			v.InspectCommand = base + " inspect"
			v.ReportCommand = base + " enable-reporting"
			v.ReturnURL = aiResumeURL(v.Draft, c.ID)
			v.LocalSetupURL = "http://127.0.0.1:8765/?" + (url.Values{"connector": {c.ID}, "controller": {s.idp.Issuer}, "mode": {"ai-cluster"}}).Encode()
		}
	}
	renderHTML(w, "gpu-setup.html", v, 200)
}
