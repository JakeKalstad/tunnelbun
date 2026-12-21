package control

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"tunnelbun/internal/core"
	"tunnelbun/internal/identity"
)

type setupGoal struct {
	ID, Title, Description, Action string
}

var setupGoals = []setupGoal{
	{"home", "Home or office network", "Reach computers, phones and devices on a private home or office network.", "Set up a private network"},
	{"cluster", "Managed cluster mesh", "Connect Linux hosts and deploy a Kubernetes cluster with a private API endpoint.", "Set up a cluster"},
	{"peer", "Encrypted peer session", "Invite another person for private browser-to-browser text, voice and video.", "Start a private session"},
	{"agent", "Agentic workload", "Give Hermes, vLLM or another workload its own private network identity and controlled access.", "Set up a workload"},
	{"private-ai", "Private AI", "Deploy Pipkin and vLLM on a local or connected GPU cluster.", "Deploy Private AI"},
	{"host", "Use this machine as a gateway", "Connect a Linux host to a network and optionally share access to its local LAN.", "Set up gateway host"},
	{"dns", "Provide private DNS and ad blocking", "Set up a filtering resolver for connected devices on a selected gateway.", "Set up DNS protection"},
	{"local-dns", "Protect browsing on the gateway itself", "Send the gateway computer's own DNS requests through its filtering resolver.", "Set up local DNS"},
}

func findSetupGoal(id string) (setupGoal, bool) {
	for _, g := range setupGoals {
		if g.ID == id {
			return g, true
		}
	}
	return setupGoal{}, false
}

func goalAllowed(u identity.User, goal string) bool {
	return u.Admin() || goal == "peer" || goal == "agent"
}

type journeyAction struct {
	Title, Detail, Status, Label, URL string
}
type journeyView struct {
	Layout
	Goals                  []setupGoal
	Goal                   setupGoal
	Networks               []core.Network
	Selected               core.Network
	Draft                  core.Network
	Actions                []journeyAction
	LocalCommands          bool
	GatewayName, GatewayID string
}

func journeyURL(goal, network string) string {
	q := url.Values{}
	if goal != "" {
		q.Set("goal", goal)
	}
	if network != "" {
		q.Set("network", network)
	}
	if len(q) == 0 {
		return "/start"
	}
	return "/start?" + q.Encode()
}

func (s *Server) journey(r *http.Request, u identity.User, goal, network string) journeyView {
	v := journeyView{Layout: s.layout(r, "Guided setup", "start")}
	v.Goal, _ = findSetupGoal(goal)
	for _, g := range setupGoals {
		if goalAllowed(u, g.ID) {
			v.Goals = append(v.Goals, g)
		}
	}
	d := s.store.Snapshot()
	for _, n := range d.Networks {
		if allowed(u, n.ID) {
			v.Networks = append(v.Networks, n)
			if n.ID == network {
				v.Selected = n
			}
		}
	}
	sort.Slice(v.Networks, func(i, j int) bool { return v.Networks[i].Label() < v.Networks[j].Label() })
	if v.Selected.ID == "" || v.Goal.ID == "" {
		return v
	}

	id := v.Selected.ID
	q := url.QueryEscape(id)
	setup := networkURL(id) + "/setup"
	g := d.Gateways[id]
	readiness := s.readiness(d, v.Selected)
	dns := makeDNSGuide(d, v.Selected, readiness.Health)
	v.GatewayName = dns.GatewayName
	v.GatewayID = g.NodeID
	if v.GatewayName == "" {
		v.GatewayName = d.Nodes[g.NodeID].Name
	}
	add := func(title, detail, status, label, href string) {
		v.Actions = append(v.Actions, journeyAction{title, detail, status, label, href})
	}
	addGateway := func() {
		status, dest, label := readiness.Title, setup+"?step=host", "Set up gateway"
		if readiness.Configured {
			dest, label = setup+"?step=verify", "Check gateway"
		}
		if readiness.DNSNeedsRepair {
			label = "Repair DNS"
		}
		if readiness.Ready {
			status, label = "Locally ready", "Manage gateway"
		}
		if v.Admin {
			add("Choose and prepare a gateway", "Run the generated commands on an enrolled Linux machine. Use a reachable LAN or public endpoint; a browser cannot identify or install software on your laptop.", status, label, dest)
		} else {
			add("Gateway readiness", "An administrator must prepare a Linux gateway before downloading workload profiles.", status, "", "")
		}
	}
	addDNS := func() {
		status := "Not enabled"
		if g.DNS {
			status = "Awaiting verification"
		}
		if dns.Verified {
			status = "Resolver responding"
		}
		add("Enable filtered DNS on the gateway", "Enable filtering in the network settings, then apply resolver configuration on that gateway. Other devices must use its DNS addresses.", status, "DNS setup", "/capabilities?network="+q+"&capability=dns")
	}
	addLocal := func() {
		status := "Resolver must be ready"
		if dns.Verified {
			status = "Ready for local opt-in"
			v.LocalCommands = true
		}
		add("Filter browsing on the gateway computer", "This is separate from serving DNS to other devices. On the selected Linux gateway, opt in with tunnelbunctl; no second enrolment is needed.", status, "Local DNS setup", journeyURL("local-dns", id))
	}
	switch goal {
	case "home", "host":
		addGateway()
		addDNS()
		addLocal()
		add("Connect your devices", "Use guided installation, WireGuard exports or QR codes. Connect a device and check its handshake.", "", "Connect a device", "/connect?network="+q)
		add("Invite someone", "Share an invitation with a family member or colleague.", "", "Invite & onboard", "/onboarding?network="+q)
	case "dns":
		addGateway()
		addDNS()
		addLocal()
	case "local-dns":
		addGateway()
		addDNS()
		if dns.Verified {
			v.LocalCommands = true
		}
	case "cluster":
		hosts := 0
		for _, n := range d.Nodes {
			if n.Network == id && !n.Revoked && !n.Static {
				hosts++
			}
		}
		add("Connect Linux cluster hosts", "Install the managed Linux agent on each intended server; for a direct mesh configure reachable endpoints. A gateway is optional for Linux peers.", fmt.Sprintf("%d managed host(s) enrolled", hosts), "Enroll a Linux host", "/connect?platform=linux&network="+q)
		add("Deploy your cluster", "Select an enrolled host, check Docker, k3d and kubectl, then generate its local cluster script. Current k3d provisioning runs on one host; this does not automatically orchestrate a multi-host Kubernetes cluster.", "", "Open cluster setup", "/clusters?network="+q)
		add("Check access and connectivity", "Verify the mesh API endpoint, peer traffic and access policies. Enrol additional hosts explicitly.", "", "Manage network", networkURL(id))
	case "peer":
		if v.Admin {
			add("Invite your peer", "Both people need an authorised account on the same network. Send a private access invitation before sharing the room.", "", "Create invitation", "/onboarding?network="+q)
		} else {
			add("Invite your peer", "Ask your administrator to grant the other person access to this network before sharing a room link.", "", "", "")
		}
		add("Connect the devices (if using the VPN)", "For mesh transport, connect each device; mobile exports need a ready gateway. Browser WebRTC may use direct or relayed transport rather than the VPN.", "", "Connect a device", "/connect?network="+q)
		add("Start an encrypted session", "Create a two-person room and share its link. Camera and microphone are optional.", "", "Create a room", "/rtc?network="+q)
		if v.Admin {
			add("Optional: relay for difficult networks", "If direct browser-to-browser connectivity fails, configure and verify the private STUN/TURN relay.", "", "Relay setup", "/relay")
		}
	case "agent":
		addGateway()
		if v.Admin {
			add("Deploy Private AI", "Connect a GPU cluster, choose a model and run Pipkin with vLLM. Advanced managed Linux VPN deployment is also available.", "", "Open Private AI", "/quickstart-ai?network="+q)
			add("Decide what the workload may reach", "For a restricted workload, review network access rules and explicitly grant required peer services. The persistent runtime also has default-deny namespace rules.", "", "Configure network access", "/access-policy?network="+q)
		}
		add("Download profile, install runtime and deploy", "Use an individual VPN profile, a trusted runtime outside your home directory for managed mode, and explicit permissions. Interactive mode can use your normal user installation.", "", "Open workload wizard", "/connect?platform=agent&network="+q)
		if v.Admin {
			add("Manage deployed workloads", "Register an execution host if you want inventory and lifecycle controls in the controller.", "", "Manage agents", "/agents")
		}
	}
	return v
}

func (s *Server) startPage(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.idp.Auth(r)
	if !ok {
		s.signIn(w, r)
		return
	}
	goal, network := r.URL.Query().Get("goal"), r.URL.Query().Get("network")
	if goal != "" {
		if _, ok := findSetupGoal(goal); !ok {
			fail(w, http.StatusNotFound)
			return
		}
		if !goalAllowed(u, goal) {
			s.forbidden(w, r)
			return
		}
	}
	v := s.journey(r, u, goal, network)
	if network != "" && v.Selected.ID == "" {
		fail(w, http.StatusNotFound)
		return
	}
	renderHTML(w, "start.html", v, http.StatusOK)
}

var nonID = regexp.MustCompile("[^a-z0-9]+")

func networkSlug(name string) string {
	id := strings.Trim(nonID.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if len(id) > 54 {
		id = strings.TrimRight(id[:54], "-")
	}
	return id
}

func (s *Server) startCreate(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.post(w, r)
	if !ok {
		return
	}
	u, ok := s.idp.Store.User(sess.Username)
	if !ok {
		s.forbidden(w, r)
		return
	}
	goal := r.PostForm.Get("goal")
	if _, ok := findSetupGoal(goal); !ok {
		fail(w, http.StatusBadRequest)
		return
	}
	n := core.Network{ID: strings.TrimSpace(r.PostForm.Get("id")), Name: strings.TrimSpace(r.PostForm.Get("name")), Prefix: r.PostForm.Get("prefix"), Prefix6: strings.TrimSpace(r.PostForm.Get("prefix6"))}
	if n.ID == "" {
		n.ID = networkSlug(n.Name)
	}
	var err error
	if n.Name == "" || !core.ValidNetworkID(n.ID) {
		err = fmt.Errorf("%w: enter a network name and an address-friendly ID (lowercase letters, digits or hyphens)", core.ErrInvalid)
	} else {
		s.accessMu.Lock()
		err = s.store.CreateNetwork(n, sess.Username)
		s.accessMu.Unlock()
	}
	if err != nil {
		v := s.journey(r, u, goal, "")
		v.Draft = n
		status := http.StatusBadRequest
		if errors.Is(err, core.ErrConflict) || errors.Is(err, core.ErrFull) {
			status = http.StatusConflict
		} else if !errors.Is(err, core.ErrInvalid) {
			status = http.StatusInternalServerError
		}
		if status == http.StatusInternalServerError {
			v.Error = "Could not create the network. Check controller logs."
		} else {
			v.Error = err.Error()
		}
		renderHTML(w, "start.html", v, status)
		return
	}
	http.Redirect(w, r, journeyURL(goal, n.ID), http.StatusSeeOther)
}
