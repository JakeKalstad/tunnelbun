package control

import (
	"context"
	"net/http"
	"time"
)

type relayView struct {
	Layout
	Endpoint, Probe, Step string
	ProbePassed           bool
	Steps                 []wizardStep
}

func (s *Server) relayPage(w http.ResponseWriter, r *http.Request) {
	l := s.layout(r, "RTC relay", "relay")
	if l.User == "" {
		http.Redirect(w, r, "/login", 303)
		return
	}
	if !l.Admin {
		fail(w, 403)
		return
	}
	v := relayView{Layout: l, Endpoint: s.turnEndpoint()}
	v.Step = r.URL.Query().Get("step")
	if v.Step != "configure" && v.Step != "apply" && v.Step != "verify" {
		v.Step = "configure"
		if v.Endpoint != "" {
			v.Step = "verify"
		}
	}
	if r.URL.Query().Get("probe") == "1" {
		v.Step = "verify"
	}
	for i, step := range []string{"configure", "apply", "verify"} {
		v.Steps = append(v.Steps, wizardStep{ID: step, Label: []string{"Configure", "Apply locally", "Verify"}[i], Number: i + 1, Current: step == v.Step, URL: "/relay?step=" + step})
	}
	if r.URL.Query().Get("probe") == "1" && s.settings.TURN != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if e := s.settings.TURN.Probe(ctx); e != nil {
			v.Probe = "STUN binding failed. Check the relay service, overlay address and firewall."
		} else {
			v.ProbePassed = true
			v.Probe = "STUN binding passed from the controller. TURN allocation and browser media still require a relay-only room test."
		}
	}
	renderHTML(w, "relay.html", v, 200)
}
