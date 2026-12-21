package control

import (
	"net/http"
	"sort"

	"tunnelbun/internal/core"
)

type runbookStep struct {
	Title, Text, Command string
}

type opsRunbook struct {
	ID, Title, Summary, Caution, Verify, Escalate string
	Steps                                         []runbookStep
}

var opsRunbooks = []opsRunbook{
	{
		ID: "connectivity", Title: "Remote connectivity", Summary: "A client cannot reach a private service.",
		Caution: "Keep an independent management path before changing gateway settings. Do not disable confinement or expose SSH/RDP publicly to diagnose a connection.",
		Steps: []runbookStep{
			{"Check controller and gateway", "On the installed controller, check service status and gateway readiness. On the affected managed Linux device, check the agent locally.", "make doctor\nsudo tunnelbunctl doctor"},
			{"Check the tunnel", "On the source machine, confirm the enrolled device and expected WireGuard interface. See the last handshake and transfer counters; never share private keys.", "sudo wg show"},
			{"Check service permission", "Open Remote access, select the restricted network and compare source, destination and port. Wait for the current policy report. On the destination verify the service is bound to the overlay or an intended interface.", "sudo ss -lnt"},
			{"Test from the source", "Use the authorized remote client and verified server identity. Repeat from an enrolled device without the grant to confirm it cannot connect.", ""},
		},
		Verify:   "Authorized source connects, unauthorized source fails, and the service logs show the expected authenticated account.",
		Escalate: "If gateway health is stale, investigate reachability to the controller, UDP endpoint, DNS and routing. If the policy is current but the service still fails, investigate the destination firewall/service.",
	},
	{
		ID: "device-loss", Title: "Lost or compromised device", Summary: "Contain a stolen device, exposed private key or compromised account.",
		Caution: "Do not assume a queued revocation or stale gateway report proves access is blocked. If a host cannot sync, quarantine it independently.",
		Steps: []runbookStep{
			{"Contain access", "In All devices, revoke the affected device. In Remote access remove affected permissions; in Agents revoke the execution host if relevant. Stop managed workloads locally if possible.", ""},
			{"Revoke identity credentials", "In People & access disable compromised accounts or remove membership; in Security revoke sessions. Revoke automation and service keys separately. Rotate destination SSH keys, credentials and compromised MFA factors.", ""},
			{"Check gateway enforcement", "Check the current policy and fresh health. On an independent trusted gateway confirm the old peer is absent and test that old credentials cannot connect.", "sudo tunnelbunctl doctor\nsudo wg show"},
			{"Preserve evidence", "Export audit history to a restricted evidence location, record times and affected IDs, and preserve relevant service logs privately. Re-enroll using new credentials only after review.", ""},
		},
		Verify:   "Old device and application credentials are denied, removed grants no longer pass traffic, and remaining authorized access still works.",
		Escalate: "If the gateway or controller is compromised, isolate it at the network level and use a trusted recovery environment. Do not rely on the compromised control plane.",
	},
	{
		ID: "agent-stop", Title: "Stop or revoke a managed agent", Summary: "Contain a misbehaving workload and validate shutdown.",
		Caution: "Remote lifecycle actions affect locally approved systemd workloads only. A disconnected host cannot receive a stop; desired state is not observed process state.",
		Steps: []runbookStep{
			{"Request stop", "Open Agents and select Stop. For a compromised host revoke the execution-host credential as well as associated VPN device and automation/service keys.", ""},
			{"Verify locally", "Use a trusted terminal on the execution host and substitute the actual locally managed workload name. The stop command also disables reboot start.", "sudo tunnelbunctl agent-vpn stop NAME\nsudo tunnelbunctl agent-vpn managed-status NAME"},
			{"Verify network denial", "From trusted infrastructure, confirm the workload can no longer receive or send traffic after the relevant policy/device revocation. Check for retained access via other credentials.", ""},
		},
		Verify:   "Local workload is stopped, boot activation is disabled, and revoked access is rejected. Preserve workload state for investigation.",
		Escalate: "If local confirmation is unavailable, isolate the host using an independent firewall or console; do not treat unknown as stopped.",
	},
	{
		ID: "backup-restore", Title: "Backup and restore drill", Summary: "Create encrypted controller backups and prove recoverability.",
		Caution: "Use a new private output filename on encrypted storage. Never overwrite production state or restore into a running controller. Do not back up concurrently with upgrade or CA rotation.",
		Steps: []runbookStep{
			{"Create an encrypted snapshot", "Run from the source checkout on the installed controller. Supply a secure passphrase when prompted and replace the example path.", "make backup-online BACKUP=/absolute/path/new-backup.gpg"},
			{"Validate and stage", "Use a separate protected staging environment and a unique drill name. For PostgreSQL use the documented restore-postgres path with a separate empty database.", "make restore-check BACKUP=/absolute/path/new-backup.gpg NAME=drill"},
			{"Recover in isolation", "Follow the checkpoint 01 restore procedure. Before exposing recovered state, invalidate restored credentials using the stopped controller's normal recovery environment and reconcile all post-snapshot changes.", ""},
			{"Verify and record", "Test identity, MFA, device denial, network access and audit history. Record restore duration and last successful drill; remove plaintext staging safely.", ""},
		},
		Verify:   "Snapshot decrypts and stages successfully, isolated controller can serve authorized requests, and old/revoked credentials cannot regain access.",
		Escalate: "If the integrity check fails, retain the last verified encrypted snapshot and investigate. Do not cut over.",
	},
	{
		ID: "policy-outage", Title: "Controller or gateway outage", Summary: "Diagnose a fail-closed lease or a gateway that cannot apply policy.",
		Caution: "The mesh lease deliberately expires when polling stops. Do not lengthen the grace period or flush nftables to restore traffic blindly. Use an independent console.",
		Steps: []runbookStep{
			{"Check installed services", "On their respective machines inspect the controller and agent state. Logs may contain sensitive operational data; keep them private.", "make status\nsudo journalctl -u tunnelbun -n 50 --no-pager\nsudo journalctl -u tunnelbunctl -n 50 --no-pager"},
			{"Check controller reachability", "Verify the configured stable HTTPS origin, certificate trust, time and route to the controller outside the leased mesh interface.", "sudo tunnelbunctl doctor"},
			{"Recover the failed component", "Resolve the diagnosed issue using the independent management path. Restart only the affected service after reviewing its state; do not clear credentials or bypass the firewall.", ""},
			{"Check policy renewal", "Confirm a fresh matching report and test both granted and denied traffic. Check old connections as well as new connections.", ""},
		},
		Verify:   "Agent reports current policy and the expected tunnel/forwarding health; permitted and denied traffic behave correctly.",
		Escalate: "If the lease continually expires, investigate controller reachability and latency, stale credentials, policy application errors and host clock. Maintain the fail-closed state.",
	},
	{
		ID: "upgrade", Title: "Release and upgrade", Summary: "Promote a reviewed release and safely update installed systems.",
		Caution: "A source archive is not an approved release. Verify signed artifacts, scan results and independent approval. Upgrades may interrupt mesh traffic; retain separate console access and a tested backup.",
		Steps: []runbookStep{
			{"Validate the release", "In the trusted release checkout use the pinned scanner and run the release gate. Complete independent and live deployment checks.", "make security-tools\nmake release-check"},
			{"Prepare maintenance", "Take and verify an encrypted controller backup and preserve remote workload state separately. Check release notes and migration compatibility.", ""},
			{"Upgrade", "From the reviewed source checkout upgrade the installed standard controller and agent. Update standalone agents and execution-host pollers separately as needed.", "make upgrade"},
			{"Verify", "Check versions and local health, then verify remote access, grant denial, MFA/login and backup schedule.", "make status\nmake doctor"},
		},
		Verify:   "Expected build is installed, agents reapply current policy, acceptance tests pass, and backup/recovery remains usable.",
		Escalate: "Stop rollout at the first failed acceptance check. Do not downgrade against incompatible state; restore only from a verified recovery plan.",
	},
}

type opsView struct {
	Layout
	Runbooks      []opsRunbook
	Selected      *opsRunbook
	Networks      []opsNetwork
	ActiveDevices int
	BackupStatus  string
}

type opsNetwork struct {
	Network    core.Network
	Status     string
	Restricted bool
}

func (s *Server) opsPage(w http.ResponseWriter, r *http.Request) {
	s.accessMu.RLock()
	defer s.accessMu.RUnlock()
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	v := opsView{Layout: s.layout(r, "Operations", "operations"), Runbooks: opsRunbooks,
		BackupStatus: "Not monitored by controller; check the backup timer and last verified restore."}
	id := r.URL.Query().Get("runbook")
	if id != "" {
		for i := range opsRunbooks {
			if opsRunbooks[i].ID == id {
				v.Selected = &opsRunbooks[i]
				break
			}
		}
		if v.Selected == nil {
			fail(w, http.StatusNotFound)
			return
		}
	} else {
		d := s.store.Snapshot()
		for _, n := range d.Nodes {
			if !n.Revoked {
				v.ActiveDevices++
			}
		}
		for _, n := range d.Networks {
			ready := s.readiness(d, n)
			v.Networks = append(v.Networks, opsNetwork{n, ready.Title, d.AccessPolicies[n.ID].Restricted})
		}
		sort.Slice(v.Networks, func(i, j int) bool { return v.Networks[i].Network.ID < v.Networks[j].Network.ID })
	}
	renderHTML(w, "operations.html", v, http.StatusOK)
}
