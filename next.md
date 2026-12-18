# Next development pass

## Naming checkpoint

- [x] Unified Tunnelbun Go module, executables, client package, deployment resources, firewall and identity identifiers.
- [ ] Verify driver-linked controller build and clean host installation using the renamed paths; re-enrol clients.

## Persistence implementation checkpoint

Relational schema 4 remains the sole controller backend. SQLite is the default and PostgreSQL uses pgx. Legacy state is disposable: no migration is planned. Frontend layout is preserved; product identifiers and command examples are updated.

- [x] Typed repositories, atomic bootstrap, backend selection, controller and administrative integration.
- [x] Shared fenced identity/network transactions, revocation audit preservation and network retirement.
- [x] Targeted device enrollment, endpoint updates and revocation; targeted automation credential creation and revocation.
- [x] Targeted MFA factor verification and replay prevention.
- [x] Revision-checked workload desired state and targeted inventory changes.
- [x] Changed-entity identity SQL projection, no-change network reconciliation fast path, bounded audit allocation improvements.
- [x] Startup relational invariant checks; schema and failure-injection regression coverage.
- [x] Offline encrypted SQLite backup, opt-in online SQLite snapshot, PostgreSQL native dump and staged restoration tooling; local and mocked backup regressions.
- [x] Domain-layer endpoint mutation benchmarks (mock repositories, not database I/O).

## User-owned live verification gates (P0 remains open until these pass)

- [ ] `make deps` and commit `go.sum`; `make build`, `make test`, `make vet`, `make release-check` on a connected development machine.
- [ ] Real driver SQLite integration and restart/rollback tests; run `python3 tests/storage_smoke.py --new bin/tunnelbun`.
- [ ] Dedicated PostgreSQL bootstrap, restart, concurrent access and ownership-loss checks; repeat domain lifecycle and rollback tests on a real database.
- [ ] SQLite offline/online encrypted recovery drills and PostgreSQL dump/restore to an isolated empty target. Confirm restored identities, devices, keys and audits.
- [ ] Live installation, upgrade, network enforcement, backup recovery and SQL performance benchmarks; vulnerability scanning.

## Further engineering (not certified as finished)

Some less frequent domain mutations still clone whole state and compare collections, and credential lookups and enrollment allocation still scan in-memory maps. Do not treat the controller as multi-writer or HA-ready. Consider further entity-level contracts/indexes based on actual profiling, and extend cross-domain and invariant coverage as new operations are added. Follow `docs/dual-database.md` for the current handoff. Continue P0 agent confinement and OIDC/credential hardening, managed GPU workloads, MCP OAuth/approval and release provenance before production promotion. HA remains a separate milestone.

## Managed confinement / GPU implementation checkpoint

- [x] Exclusive host-local managed physical GPU reservations; MIG and ambiguous mappings rejected; reservation persists through stop and failed retirement.
- [x] Actual post-Landlock character-device open probe and least-privilege device groups; CPU-only device exclusion.
- [x] Runtime namespace, capability, seccomp and cgroup resource verification; bounded private scratch/SHM, disabled swap, default CPU limit.
- [x] Strict IPC default, Landlock ABI 5/6 enhancements, opt-in ABI 9 private UNIX sockets with no fallback; compatible vLLM single-engine profile request on strict mode.
- [x] Opt-in persistent block/inode quotas (systemd 258+ and project-quota filesystem), actual quota readback and targeted quota mutation seccomp.
- [x] Serialized local lifecycle operations, retirement marker, remote reconciliation exclusion, telemetry parsing.
- [x] Policy, failure-injection and kernel-specific regression tests; managed deployment docs and local capability probe.

Live gates are listed in `docs/p0-confinement.md`: systemd mount/cgroup, GPU/CUDA/vLLM, WireGuard isolation, ABI-9 socket tests, project quota and restart/retirement drills on target hardware. Strict mode is supported on older Landlock kernels; vLLM compatibility remains version-specific. No automatic deployment migration, hard VRAM quota, MIG, remote runtime installation or hostile-tenant certification is claimed. Existing local units need fresh deployment. Keep the frontend unchanged. The next engineering priority is OIDC/credential hardening, followed by MCP OAuth/approval, dashboard provisioning, reconciliation and release provenance.

## OIDC and credential hardening checkpoint

- [x] Encrypt recoverable TOTP secrets and active signing keys with AES-256-GCM at the SQL boundary.
- [x] Independent private installation key; reject missing, invalid or mismatched keys.
- [x] Emergency offline signing-key replacement; remove all old verification keys.
- [x] Client-scoped opaque token revocation, issuer identification and browser-session-bound consent.
- [x] OAuth malformed request, cross-client revocation and consent replay regression coverage.
- [x] Encrypted backup includes the matching identity key; document recovery.
- [ ] Operator: real SQL ciphertext/restart and recovery drills; relying-party OIDC interoperability and external security/conformance review.

No legacy migration; existing unencrypted development state must be replaced. No refresh-token support or automatic external JWT invalidation is claimed. Next implementation priority: MCP OAuth and approval workflows.

## V1 private AI quick start and retention checkpoint

- [x] Controller ZDR intent, DNS no-query collection and trace-export opt-out.
- [x] Managed workload ZDR policy: memory-backed home, null application output, host-reported retention.
- [x] Guided private model deployment and isolated Pipkin client setup; Kubernetes manifest generation and model staging.
- [ ] Live ZDR, model download, CUDA/vLLM, Pipkin and cluster network enforcement drills in docs/v1-ai-quickstart.md.
- [x] Native Pipkin ZDR launch in a zero-swap scope, vLLM no-log/no-prefix-cache enforcement, ingress-only model firewall and running-host evidence.
- [x] Strict Kubernetes session Job with loopback-only inference, tmpfs, deny-all NetworkPolicy and native ZDR preflight.
- [ ] Live kernel/GPU/CNI and remote retention verification; independent compliance certification and remote installation orchestration remain outside this checkpoint.
