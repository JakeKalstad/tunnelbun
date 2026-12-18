package control

import (
	"net/http"
	"time"
	"tunnelbun/internal/core"
	"tunnelbun/internal/dnsfilter"
)

func (s *Server) dnsReportAPI(w http.ResponseWriter, r *http.Request) {
	token := bearer(r)
	if token == "" {
		fail(w, 401)
		return
	}
	if s.settings.ZeroDataRetention {
		// Do not decode or retain query payloads from older gateways.
		fail(w, http.StatusForbidden)
		return
	}
	var v core.DNSReport
	if !decode(r, &v) {
		fail(w, 400)
		return
	}
	if e := s.reconcileAccess(); e != nil {
		apiError(w, e)
		return
	}
	if e := s.store.ReportDNS(r.PathValue("id"), token, v); e != nil {
		apiError(w, e)
		return
	}
	writeJSON(w, map[string]bool{"OK": true})
}

type dnsNetworkView struct {
	Network      core.Network
	Gateway      core.Gateway
	Report       core.DNSReport
	Health       readiness
	DNSGuide     dnsGuide
	SourceStatus string
	BlockRate    int
}
type dnsView struct {
	Layout
	Networks              []dnsNetworkView
	SourceURL, SourceName string
	ZDR                   bool
}

func (s *Server) dnsPage(w http.ResponseWriter, r *http.Request) {
	l := s.layout(r, "DNS protection", "dns")
	if l.User == "" {
		http.Redirect(w, r, "/login", 303)
		return
	}
	if !l.Admin {
		fail(w, 403)
		return
	}
	v := dnsView{ZDR: s.settings.ZeroDataRetention, Layout: l, SourceURL: dnsfilter.SourceURL, SourceName: dnsfilter.SourceName}
	d := s.store.Snapshot()
	for _, n := range d.Networks {
		if selected := r.URL.Query().Get("network"); selected != "" && selected != n.ID {
			continue
		}
		x := dnsNetworkView{Network: n, Gateway: d.Gateways[n.ID], Report: s.store.DNSReport(n.ID), Health: s.readiness(d, n), SourceStatus: "No managed cache reported (starter/custom rules only, or metrics unavailable)"}
		x.DNSGuide = makeDNSGuide(d, n, x.Health.Health)
		if !x.Report.SourceUpdated.IsZero() {
			x.SourceStatus = "Managed cache present"
			if time.Since(x.Report.SourceUpdated) > 48*time.Hour {
				x.SourceStatus = "Managed cache stale; inspect refresh logs"
			}
		}
		if x.Report.Queries > 0 {
			x.BlockRate = 100 * x.Report.Blocked / x.Report.Queries
		}
		v.Networks = append(v.Networks, x)
	}
	renderHTML(w, "dns.html", v, 200)
}
