package control

import (
	"fmt"
	"net/http"
	"tunnelbun/internal/buildinfo"
	"tunnelbun/internal/core"
)

func (s *Server) operationRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/automation/openapi.json", s.operationSpec)
	m.HandleFunc("GET /api/v1/automation/metrics", s.operationMetrics)
}
func (s *Server) operationSpec(w http.ResponseWriter, r *http.Request) {
	if !s.beginAutomation(w) {
		return
	}
	defer s.endAutomation()
	k, ok := s.automationAuth(w, r)
	if !ok {
		return
	}
	writeJSON(w, automationSpec(k, s.idp.Issuer, s.canInspectInventory(k)))
}
func automationSpec(k core.AutomationKey, issuer string, inventory bool) map[string]any {
	responses := map[string]any{}
	for code, desc := range map[string]string{"200": "Successful response", "400": "Invalid request", "401": "Invalid or expired credential", "403": "Permission denied", "409": "Conflict, stale observation or operation pending", "429": "Rate or concurrency limit", "default": "Operation failed"} {
		responses[code] = map[string]string{"description": desc}
	}
	paths := map[string]any{}
	for _, tool := range automationTools(k, inventory) {
		paths["/api/v1/automation/"+tool.Name] = map[string]any{"post": map[string]any{"operationId": tool.Name, "description": tool.Description, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": tool.InputSchema}}}, "responses": responses}}
	}
	for path, op := range map[string]string{"tools": "discover_tools", "metrics": "anchor_network_metrics", "openapi.json": "openapi_document"} {
		paths["/api/v1/automation/"+path] = map[string]any{"get": map[string]any{"operationId": op, "responses": responses}}
	}
	return map[string]any{"openapi": "3.1.0", "info": map[string]string{"title": "Tunnelbun automation API", "version": buildinfo.Version, "description": "Operations available to the current bearer credential (network-scoped or explicitly controller-wide)."}, "servers": []map[string]string{{"url": issuer}}, "security": []map[string][]string{{"bearerAuth": {}}}, "components": map[string]any{"securitySchemes": map[string]any{"bearerAuth": map[string]string{"type": "http", "scheme": "bearer"}}}, "paths": paths}
}

// Scope aggregate observations to the authenticated credential's network.
func (s *Server) operationMetrics(w http.ResponseWriter, r *http.Request) {
	if !s.beginAutomation(w) {
		return
	}
	defer s.endAutomation()
	k, ok := s.automationAuth(w, r)
	if !ok {
		return
	}
	snap := s.store.Snapshot()
	inventory := s.canInspectInventory(k)
	enrolled, managed, fresh, clusters, ready, known := 0, 0, 0, 0, 0, 0
	for _, n := range snap.Nodes {
		if n.Network != k.Network || n.Revoked || (!inventory && n.Owner != k.Owner) {
			continue
		}
		enrolled++
		if n.Static {
			continue
		}
		managed++
		if !s.store.Health(n.ID).Observed.IsZero() {
			fresh++
		}
		h := s.store.Infrastructure(n.ID)
		if !h.Observed.IsZero() {
			known++
			for _, c := range h.Clusters {
				clusters++
				if c.APIHealthy {
					ready++
				}
			}
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	for _, m := range []struct {
		name, help string
		value      int
	}{
		{"devices_enrolled", "Non-revoked devices in the credential network.", enrolled},
		{"devices_managed", "Non-revoked managed devices.", managed},
		{"devices_health_fresh", "Managed devices with fresh health reports.", fresh},
		{"infrastructure_reports_fresh", "Hosts with fresh infrastructure reports.", known},
		{"clusters_reported", "Clusters in fresh infrastructure reports.", clusters},
		{"clusters_api_reported_healthy", "Clusters whose latest fresh report says API is healthy.", ready},
	} {
		fmt.Fprintf(w, "# HELP tunnelbun_%s %s\n# TYPE tunnelbun_%s gauge\ntunnelbun_%s{network=%q} %d\n", m.name, m.help, m.name, m.name, k.Network, m.value)
	}
}
