# Private AI UX 08 — local kernel preflight

This update is based on UX 07. It preserves the existing secure pairing,
restricted Kubernetes access, ZDR workload policy, loopback-only local
authorization and deploy/cancel behavior.

## Upgrade

Close the old local setup assistant, update the source checkout, and run
`make upgrade` (or rebuild and restart the development controller). No
uninstall, controller identity reset, registration reset, or cluster deletion
is required.

For a new dedicated GPU workspace, use the exact registration-specific
`make provision-local … MODE=gpu` command shown by Private AI. Opening the
assistant in GPU mode checks kernel compatibility before the browser starts.
If the standard NVIDIA container runtime is not already working, the
`make provision-local-gpu` alternative provides the existing locally
approved host preparation workflow.

On kernels where reading the BPF JIT hardening sysctl requires root, the
interactive terminal reads only that setting using sudo. The browser
worker never invokes sudo. The narrowly typed result is memory-only, is
accepted only for a new GPU workspace, and expires after 15 minutes
(including suspend time). The worker prefers the live procfs value and
rechecks immediately before creating the cluster. Missing/expired checks
and enabled hardening produce different actionable messages. No sysctl
value is changed. A previously permissive user-owned Tunnelbun config
directory is made private (0700), fixing an earlier source of receipt
creation failures without deleting any saved credentials.

Device activation and pairing continue to use the configured verified
HTTPS controller origin (normally an mDNS name). The local assistant
intentionally uses 127.0.0.1:8765 since it authorizes local operations on the
management machine, not on the controller's LAN interface. The dashboard
now explains the distinction and labels its navigation group Compute & Apps.

## Local verification

Run from the updated checkout:

```sh
make test
make build
python3 -m unittest discover -s tests -p 'test_*.py'
python3 tests/provision_browser_smoke.py --chromium /usr/bin/chromium
```

For live verification, use the same registered connection in Private AI.
Start the GPU assistant, approve the read-only terminal check if required,
open the printed one-time authorization link, create the workspace and
verify its scoped connector. Then check:

```sh
minikube -p tunnelbun-gpu status
kubectl --kubeconfig "$HOME/.kube/tunnelbun-tunnelbun-gpu.config" \
  --context tunnelbun-gpu get nodes \
  -o custom-columns='NODE:.metadata.name,GPU:.status.allocatable.nvidia\.com/gpu'
```

The live check needs a Linux NVIDIA host and its real Docker and Kubernetes
runtime; offline regression tests mock these operations.
