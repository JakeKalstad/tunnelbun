package control

import "net/http"

type docTopic struct{ ID, Title, Summary string }

var topics = []docTopic{
	{"remote-access", "Remote access", "Connect to private SSH, RDP, VNC and HTTPS services from enrolled devices."},
	{"operations", "Operational runbooks", "Diagnose outages, revoke compromised credentials and perform recovery drills."},
	{"agents", "Managed execution hosts", "Register hosts and control locally approved agent workloads."},
	{"start", "Quick start", "Build, bootstrap and connect your first device."},
	{"local", "Local HTTPS and discovery", "Connect on the LAN using mDNS, private TLS certificates and local IPs."},
	{"onboarding", "Invite and onboard", "Share links and QR codes, register users and connect phones or PCs."},
	{"connect", "Connect a device", "Android phones, tablets, TV, computers and activation codes."},
	{"networks", "Networks and access", "Create networks, choose addresses and grant access."},
	{"linux", "Linux agent", "Install, enrol and maintain a managed node."},
	{"chromecast", "Chromecast and Google TV", "Choose the right setup for your television, casting, LAN routing and DNS filtering."},
	{"gateway", "Gateways and home LANs", "Reach devices that cannot install a VPN."},
	{"dns", "DNS and ad blocking", "Enable filtering, exceptions and whole-house DNS."},
	{"identity", "Identity, OIDC and LDAP", "Manage accounts, groups, clients and directory imports."},
	{"kubernetes", "Kubernetes", "Guided k3d development clusters, private API and authentication."},
	{"rtc", "Messages and calls", "Private WebRTC rooms, peer messaging, microphone and camera."},
	{"deploy", "Deployment and maintenance", "HTTPS, backups, upgrades and security checklist."},
	{"troubleshoot", "Troubleshooting", "Connection failures, DNS and device revocation."},
}

type docsPage struct {
	Layout
	Topics       []docTopic
	Topic, Query string
}

func (s *Server) docs(w http.ResponseWriter, r *http.Request) {
	v := docsPage{Layout: s.layout(r, "Documentation", "docs"), Topic: r.PathValue("topic"), Query: r.URL.Query().Get("q")}
	found := v.Topic == ""
	for _, t := range topics {
		if t.ID == v.Topic {
			found = true
			v.Title = t.Title
		}
		if matches(v.Query, t.Title, t.Summary, t.ID) {
			v.Topics = append(v.Topics, t)
		}
	}
	if !found {
		fail(w, 404)
		return
	}
	renderHTML(w, "docs.html", v, 200)
}
