package control

import "net/http"

func (s *Server) privacyPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	renderHTML(w, "privacy.html", struct {
		Layout
		ZDR bool
	}{s.layout(r, "Data retention", "privacy"), s.settings.ZeroDataRetention}, 200)
}
