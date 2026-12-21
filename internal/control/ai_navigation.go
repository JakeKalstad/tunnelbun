package control

import "net/url"

// Carry only non-secret deployment preferences, never approval or launch state.
// All values are revalidated by the normal deployment review handler.
func aiDraft(raw string) url.Values {
	out := url.Values{}
	if len(raw) > 8192 {
		return out
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return out
	}
	for _, k := range []string{"network", "name", "model", "revision", "retention", "pipkin_ref", "vllm_ref", "memory", "length", "storage", "pvc"} {
		if value := q.Get(k); value != "" && appClean(value, 512) {
			out.Set(k, value)
		}
	}
	return out
}
func (v guidedAIView) NavigationDraft() string {
	return aiDraft(url.Values{"network": {v.NetworkHint}, "name": {v.Name}, "model": {v.Model}, "revision": {v.Revision}, "retention": {v.Retention}, "pipkin_ref": {v.PipkinRef}, "vllm_ref": {v.VLLMRef}, "memory": {v.Memory}, "length": {v.ContextLength}, "storage": {v.Storage}, "pvc": {v.PVC}}.Encode()).Encode()
}
func aiResumeURL(draft, connector string) string {
	q := aiDraft(draft)
	q.Set("guided", "1")
	if connector != "" {
		q.Set("connector", connector)
	}
	return "/quickstart-ai?" + q.Encode()
}
func aiConnectionURL(path, draft, connector, setup string) string {
	q := url.Values{"intent": {"private-ai"}}
	if draft != "" {
		q.Set("draft", aiDraft(draft).Encode())
	}
	if connector != "" {
		q.Set("connector", connector)
	}
	if setup != "" {
		q.Set("setup", setup)
		q.Set("cluster", "tunnelbun-gpu")
	}
	return path + "?" + q.Encode()
}
func (v guidedAIView) GPUURL() string {
	return aiConnectionURL("/gpu-setup", v.NavigationDraft(), v.Connector, "") + "#existing-gpu"
}
func (v guidedAIView) NewGPUURL() string {
	return aiConnectionURL("/gpu-setup", v.NavigationDraft(), "", "") + "#new-gpu"
}
func (v guidedAIView) NewConnectionURL() string {
	return aiConnectionURL("/applications", v.NavigationDraft(), "", "") + "&new=1#connect-cluster"
}
func (v appView) AIResumeURL() string {
	id := v.Selected.ID
	if v.HostID != "" {
		id = v.HostID
	}
	return aiResumeURL(v.AIDraft, id)
}
func (v appView) AIConnectionURL(id string) string {
	setup := ""
	if v.GPUConnect {
		setup = "gpu"
	}
	return aiConnectionURL("/applications", v.AIDraft, id, setup)
}
func (v appView) AIGPUURL() string {
	return aiConnectionURL("/gpu-setup", v.AIDraft, "", "") + "#new-gpu"
}
func (v gpuSetupView) NewConnectionURL() string {
	return aiConnectionURL("/applications", v.Draft, "", "gpu") + "#connect-cluster"
}
func (v gpuSetupView) ExistingConnectionURL() string {
	return aiConnectionURL("/applications", v.Draft, "", "") + "&new=1#connect-cluster"
}
func (v gpuSetupView) ResumeURL() string { return aiResumeURL(v.Draft, v.Connector) }

// Prefer a unique verified GPU cluster, without overriding explicit scope.
func preferredGPUConnector(clusters []guidedCluster, network, target string) string {
	var ready []guidedCluster
	for _, c := range clusters {
		if c.GPU.Known() && c.GPU.Ready > 0 {
			ready = append(ready, c)
		}
	}
	return preferredAIConnector(ready, network, target)
}
