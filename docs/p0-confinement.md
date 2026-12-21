# P0: managed workload confinement

## Identity and trust boundaries

An administrator creates a service identity on the AI agents & automation page. It is independent of a human login, restricted to one network and read-only API/MCP tools, expires after 1–30 days and is individually revocable. Store the token using `--credential NAME=PRIVATE_FILE`; never put it in command arguments. Automatic service-token provisioning and OAuth approvals remain separate work.

Persistent managed workloads, not interactive `agent-vpn run`, get the confinement described here. Interactive mode is network isolation only and prints a warning. Local root administrators, the Linux kernel, systemd and NVIDIA driver are trusted. This is defense in depth for managed applications, not a security boundary for adversarial tenants sharing the same GPU driver.

## Enforced launch policy

Managed units use a dedicated systemd dynamic user, private persistent state, private network/mount/IPC namespaces, empty capability bounding and ambient sets, no-new-privileges, native syscall architecture, seccomp, no host fallback route, and default-deny namespace nftables. Core dumps, raw I/O, namespace changes, io_uring and other dangerous syscall groups are blocked. The worker checks actual VPN namespace identity and that mount and IPC namespaces differ from the host, verifies capability masks and seccomp status, and confirms cgroup v2 CPU, RAM, swap and task limits before executing the installed runtime. The worker closes inherited descriptors except intended standard streams. Host service socket access is not silently permitted.

Linux AMD64/ARM64 with Landlock ABI 3+ is required. The launcher rechecks trusted executable paths and read-only asset paths at every restore. Landlock restricts subsequent reads, writes and execution to standard runtime files and explicitly trusted assets, private state, temporary storage, selected devices and read-only credentials. ABI 5 adds device ioctl restriction; ABI 6 adds abstract-socket and signal scoping. ABI 9 additionally denies pathname-socket resolution outside the workload domain. These protections are applied when available without downgrading the requested IPC mode. The trusted runtime may read public system files and metadata within the permitted trees; the allowlist is not a chroot. Do not put secrets in public runtime directories. Some filesystem metadata operations are outside Landlock coverage. Shared GPU driver access is not hostile multi-tenant isolation.

- `--ipc strict` (default): standalone AF_UNIX socket creation is blocked and tested before exec. Connected socketpair IPC is permitted by systemd, and private shared memory is available. Landlock denies creation of pathname sockets.
- `--ipc private`: requires **Landlock ABI 9+**. The unit allows AF_UNIX, Landlock scopes abstract sockets, denies resolution of outside-domain pathname sockets, and allows socket creation only in its writable state/scratch trees. IPC to other processes in the same inherited Landlock domain is permitted. Older kernels refuse deployment/restore rather than falling back to unrestricted UNIX sockets. See the kernel [Landlock documentation](https://www.kernel.org/doc/html/latest/userspace-api/landlock.html) and systemd [execution settings](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html).

Model/data bundles outside the executable's `/opt/<runtime>` bundle must be granted explicitly with `--read-path /opt/models/model`. Asset paths and ancestors must be canonical, root-owned and not group/world writable; keep descendants administrator-controlled as well. No executable code should be installed in writable workload state. Trusted executable paths are checked again on launch; virtual environments with root-owned interpreter symlinks into `/usr` retain access to their own `/opt` bundle. Install all dependencies and models ahead of time.

## Resource and storage limits

| Flag | Default | Effect |
|---|---:|---|
| `--cpu-percent` | 400 | Cgroup CPU quota, 100% = one CPU |
| `--memory-mib` | 4096 | Hard cgroup RAM ceiling, swap disabled |
| `--tasks-max` | 512 | Cgroup process/thread ceiling |
| `--scratch-mib` | 256 | Each of two separate temporary tmpfs mounts |
| `--shm-mib` | 1024 | Private `/dev/shm` tmpfs |
| `--state-mib` | unset | Optional persistent block and inode quota |

Default scratch/SHM sizes are clamped to RAM. Explicit values exceeding the RAM limit are rejected. Each tmpfs is capped at 65,536 inodes. Scratch mounts are `/tmp/tunnelbun-scratch` and `/var/tmp/tunnelbun-scratch`; the worker uses the former as `TMPDIR`. Outer `/tmp` and `/var/tmp` are private systemd directories but are not writable under Landlock except for their bounded submounts. This avoids conflicts with systemd's higher-priority `PrivateTmp` mounts. Temporary filesystems are nosuid, nodev and noexec and checked from mountinfo and statvfs; a missing or oversized mount prevents exec. Applications must honor TMPDIR or use their private state rather than hardcoding writes to `/tmp`.

`--state-mib` requires systemd 258+ and an enabled project-quota filesystem supporting `FS_IOC_FSGETXATTR` and `quotactl_fd`. The generated service configures systemd's state directory block quota. A fixed root-only prestart verifier checks the assigned project ID, inheritance flag and actual hard block limit, then installs a hard inode limit of 65,536 if an equal or tighter one does not exist and reads it back. The unprivileged worker installs an additional seccomp filter blocking file attribute mutations that could change project inheritance or IDs (FS_IOC_SETFLAGS, FS_IOC_FSSETXATTR and file_setattr). Normal GPU ioctls remain allowed. The launcher does not enable filesystem quotas or repartition the host automatically. Unsupported project quota requests fail closed. Quota-free persistent state remains the development default on older systems; use an administrator-managed dedicated bounded filesystem if necessary, and do not run untrusted disk-consuming workloads without an enforced limit. The quota is for the state directory; model assets are preinstalled read-only, and journal storage remains subject to host journald policy. New units rate-limit logs but do not impose a total journal byte quota.

## Lifecycle

GPU reservations persist until destroy. Local operator actions are serialized independently from network service callbacks. Destroy writes a retirement marker before stopping services so that a remote poll or queued restore cannot re-enable a retired workload. A failed cleanup retains the marker and reservation. Destroy keeps application state; archive and remove it explicitly before reusing a name. Existing development workloads should be redeployed using the new unit policy; no automatic migration is provided. No controller schema or HTML/CSS changes are required by this pass.

## Verification and handoff

Run `make test-agent-vpn`. It covers policy parsing, GPU mapping/permissions/reservation, mocked project quota readback, runtime environment, namespace and cgroup checks, retirement guards, and kernel-specific Landlock/seccomp cases. A kernel test skips when its required facility is unavailable. See `managed-gpu.md` for the inference command and capability report.

On a disposable privileged Linux host, complete these gates before production:

- [ ] Run `tunnelbunctl agent-vpn capabilities`; confirm the actual Landlock ABI, systemd version and cgroup v2 controllers. Use `systemd-analyze verify` on generated units.
- [ ] Deploy a CPU-only workload and inspect its service journal. Verify no host GPU node is visible or openable, no host/home/controller secret is readable, credentials are read-only, and only its own state and bounded scratch are writable.
- [ ] Verify `statvfs` and mountinfo for scratch and SHM; write to each until its size/inode ceiling and confirm ENOSPC. Confirm cgroup CPU/RAM/process limits and disabled swap. Do not perform resource-exhaustion tests on production hosts.
- [ ] On a quota-enabled test filesystem, request `--state-mib`; confirm block and inode limits in the kernel, writes fail at limits, flag/project-ID mutation is denied, and restart retains the quota. Confirm the requested quota refuses startup when unsupported. Never enable quotas on an unfamiliar production filesystem without a backup and operator review.
- [ ] Verify strict mode rejects a standalone AF_UNIX socket. On ABI 9+ verify private mode can bind/connect to its own pathname and abstract sockets and rejects host-domain pathname/abstract sockets, including an outside-domain server in an otherwise allowed directory. Run the live kernel regressions.
- [ ] Deploy a single selected NVIDIA GPU. Confirm `nvidia-smi`/CUDA/PyTorch or vLLM inference works under the actual service, other GPU device nodes cannot be opened, and no unexpected devices or privileged groups are visible. Verify a second managed workload cannot reserve the same GPU even if the first is stopped; destroy then confirm a fresh workload can reserve it. Test missing UVM, changed mapping and inappropriate device group failures.
- [ ] Verify only authorised VPN peers and ports reach inference, DNS follows the configured VPN, and outside destinations/host services fail. Check separate CPU agent to GPU inference communication, reboot restoration, credential rotation and revocation.
- [ ] Confirm execution-host polling cannot start a retiring workload, including when cleanup is interrupted. Review GPU dashboard telemetry and failed-service status; do not interpret physical GPU metrics as per-process statistics.

Full systemd, WireGuard, project-quota filesystem, GPU and runtime integration cannot be certified by the mocked suite. This implementation is not a hard VRAM cap, a remote deployment system, or a hostile-tenant sandbox. Use dedicated hardware or VMs for stronger isolation.

## Kernel mesh lease and worker startup gate

The new release installs the managed namespace firewall before link activation
and revalidates/reinstalls it before every worker start. Polling agents and
gateways use a timed, kernel-enforced mesh lease. See
[enterprise hardening checkpoint 01](enterprise-hardening-01.md) for upgrade
requirements, the live test, and static profile limitations.
