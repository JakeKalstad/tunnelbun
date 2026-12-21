# Engineering continuation

The supplied checkout is the baseline. Existing HTML/CSS formatting is retained; two minimal template repairs restore parsing and the setup regression test.

## Implemented in this pass

- Optional systemd timer for encrypted offline snapshots. It does not stop the controller or bypass the state lock. Schedule it inside an independently arranged maintenance window. Failure is visible in the service journal. No automatic deletion or retention is implemented.
- Explicit local GPG signing of the four build artifacts through a signed SHA-256 manifest. This is not automated build provenance.

## Enable offline scheduled backups

Install `backup.py` and `scheduled-backup.py` into a root-owned `/usr/local/lib/tunnelbun` directory (mode 0755, files 0644). Create `/var/backups/tunnelbun` with mode 0700, owned by root. Create `/etc/tunnelbun/backup-passphrase` using a trusted root editor, mode 0600, containing a strong 16–1024 byte passphrase. Install the supplied service and timer into `/etc/systemd/system`, then run `systemctl daemon-reload`. Adjust `OnCalendar` to match an existing offline maintenance window before enabling the timer. Test with the controller stopped using `systemctl start tunnelbun-backup.service`; inspect the journal and use the existing restore-check command. Restart the controller afterwards. The timer deliberately fails if the controller is running. Monitor failures and manage retention separately.

## Release signing

After `make build`, run `bash deploy/sign-release.sh bin FULL_KEY_FINGERPRINT`. Publish the manifest and signature alongside the four artifacts. Consumers must independently obtain and trust the signing public key, verify the signature (`gpg --verify SHA256SUMS.asc SHA256SUMS`) and then run `sha256sum -c SHA256SUMS`. Never treat an unsigned checksum as authenticity evidence.

## Outstanding

MFA/recovery, GPU assignment, full confinement, independent agent identities, MCP OAuth/approval, dashboard lifecycle, reconciliation, online backup and retention, durable audit/telemetry, automated provenance, PostgreSQL/HA remain open. Do not claim production readiness from these changes.

## Continuation pass

SQLite schema 2 stores durable audit metadata transactionally with registry updates. Schema 1 is upgraded on open, importing surviving rolling history only. Administrator-only `GET /audit/history?after=0&limit=200` returns events and a next_after cursor. Local storage is not tamper-resistant; monitor database growth. External forwarding and OpenTelemetry remain outstanding.

Scheduled offline backups retain 14 snapshots by default; set BACKUP_KEEP (1–3650) in the service environment. Retention only runs following successful backup, ignores unrelated files and symlinks, and uses an exclusive lock. Backups still require an explicit offline window. Backup validation supports schemas 1 and 2.

GitHub Actions verification is configured, but remote execution and signed provenance remain unverified. Frontend files are unchanged.

## Small-milestone follow-up

- Optional dependency-free OTLP/HTTP JSON server-span exporter. Set `TUNNELBUN_TRACE_ENDPOINT=http://127.0.0.1:4318/v1/traces` in the controller environment to enable it, and run a trusted local OpenTelemetry Collector configured for OTLP HTTP reception on that address. Export uses a bounded queue (256 spans), batches of up to 64 and a three-second timeout. It rejects remote endpoints, proxies and redirects. It never exports request bodies, headers, raw paths, queries or credentials; only the route pattern, response status and timestamps. Export loss is reported in the journal. It is best-effort and drops outstanding spans on shutdown. This is not full SDK instrumentation: no propagated parent context, internal spans, metrics export or collector-side authentication, and live collector compatibility remains to be tested. Use the local collector for authenticated remote forwarding. The official Go SDK could not be downloaded in the development environment.
- Managed CPU workload units now deny mount, reboot, swap, obsolete, raw-I/O and debug syscall groups, and protect host clock and hostname. These controls apply to newly generated units; existing units must be regenerated through a controlled redeployment. Live systemd/kernel compatibility and runtime-specific tests remain required; this is defense in depth, not a complete sandbox.
- Tag-triggered GitHub Actions provenance workflow builds and tests the four artifacts, generates GitHub attestations and uploads the exact attested files. No automatic public release is created. Protect release tags and review workflow changes. On a supported GitHub repository, download the workflow artifacts and verify each with `gh attestation verify FILE --repo OWNER/tunnelbun`. Remote execution and attestation verification are not performed locally. Existing GPG manifest signing remains independent.
- Frontend source remains unchanged. MFA/recovery, GPU assignment, independent identities, MCP OAuth/approval, managed lifecycle/reconciliation and PostgreSQL/HA remain outstanding.

## Managed host continuation

See [execution-host.md](execution-host.md). Host enrollment, credential revocation, generation-scoped persistent desired state, allowlisted host reconciliation and the new Agents dashboard are implemented for locally provisioned workloads. Physical GPU readings, resource configuration and boot state are reported. Remote deployment, restart acknowledgements, workload-specific service accounts, complete sandboxing and live enforcement are still open.

## P0 security continuation

See [p0-confinement.md](p0-confinement.md). Independent read-only service identities and fail-closed Landlock filesystem allowlisting for persistent managed workers are implemented. Live systemd and GPU validation, socket-dependent runtime support, storage quotas and stronger hostile-tenant isolation remain open. Remote restart acknowledgement, dashboard provisioning, runtime installation profiles, health probes and log retrieval remain outstanding. MFA/recovery and MCP OAuth/approval are separate unfinished identity work.

## Managed confinement and GPU checkpoint

See [p0-confinement.md](p0-confinement.md) and [managed-gpu.md](managed-gpu.md). The current implementation supersedes the earlier CPU-only and socket/quotas-outstanding descriptions above. Exclusive managed GPU reservations, actual device opens, bounded scratch/SHM, actual cgroup and namespace verification, strict/ABI-9 private IPC, opt-in verified systemd-258 project quotas, and retirement guards are implemented. Hardware, systemd, project quota and model runtime validation remain live release gates. This is not hostile-tenant or hard VRAM isolation.

## Kubernetes application mesh checkpoint

See [cluster-applications.md](cluster-applications.md). The application catalogue now supports opt-in private IPv4 TCP publications from an enrolled Linux connector, explicit device grants intersected with restricted-network rules, automatically renewed short-lived leases, and network-scoped application DNS via the existing gateway resolver. The application remains a ClusterIP Service; Kubernetes access is through a scoped, local port-forward. No persistence migration is required. Publication intent is volatile by design; the dashboard requires re-publication on controller restart.

Remaining: live kind/Minikube plus WireGuard/DNS tests, declarative and durable application reconciliation with rollout history, in-cluster application-to-application ingress/egress policies, automated connector credential renewal with separate authority, and integration of the existing Pipkin/vLLM/Hugging Face and strict AI-retention workflows into this application catalogue. Generic applications and their network publications are not asserted to meet ZDR.

### Cluster onboarding and application catalogue checkpoint

Local loopback-only k3d setup, dedicated connector commands, contextual diagnostics, Docker Hub repository/tag discovery, expanded application presets and create-only generated database credentials are implemented. Remaining live verification: fresh k3d/kind/Minikube installation, registry connectivity, real image rollouts and PVC provisioning, permissions and token expiry, and optional mesh publication. Generic workloads remain standard-retention.

### Guided private AI deployment checkpoint

Implemented: connected cluster selection, suggested models and public Hugging Face search, immutable model resolution, operator-curated image catalogue and public registry digest resolution, resource estimates, actual GPU scheduling/CUDA/VRAM probe, fresh restricted namespace/PVC bootstrap, status and bounded scoped stop/resume controls, local fallback commands. Remaining live verification: actual public registry and Hub access, reviewed Pipkin/vLLM image compatibility, GPU nodes/CNI and ZDR drill. Initial provisioning is intentionally local with the operator kubeconfig; no controller cluster-admin access. Direct remote namespace creation and automatic model fit optimization are not implemented.

## Enterprise hardening checkpoint 01

See [enterprise-hardening-01.md](enterprise-hardening-01.md) for the kernel-expiring
polling-agent lease, managed-worker network startup revalidation, atomic backup
publication, online PostgreSQL/scheduled snapshots, retention restore checks,
and identity revocation and MFA recovery lifecycle. Existing deployment
assumptions and outstanding live release gates are documented there.
