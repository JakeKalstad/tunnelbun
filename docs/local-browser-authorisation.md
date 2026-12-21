# Locally authorised provisioning

## First-time setup

1. Register the cluster in Tunnelbun. Keep the registration tab open.
2. From the checkout on the management computer, as the normal management user, run `make provision-local`. For a GPU host needing NVIDIA Container Toolkit preparation, use `make provision-local-gpu` instead. The latter asks for any privileged changes before opening a browser session.
3. Open the one-time authorisation URL printed in that terminal (expires in ten minutes).
4. Open the guided setup link from the controller in the same browser. Pick a detected cluster, verify the controller CA, paste the registration token and approve. No terminal input is needed for the browser operation.
5. Check the controller's setup progress. The authenticated connector starts as a systemd user service. Keep the source checkout at its original location.

Use **Local connection settings** on the Applications screen for read-only checks, renewal/reconnection, enabling read-only GPU inventory, enabling generated credentials and stopping the connector. Stop does not remove workloads. Lock the assistant when finished or close the original terminal; the session expires after four hours. If the session is lost, restart the assistant and authorise again. The user service remains running independently.

## Authority boundary

* The HTTP server listens solely on 127.0.0.1:8765. A random, single-use bootstrap capability is generated locally; the controller does not receive it. Exact Host and Origin, an HttpOnly SameSite cookie and a CSRF token protect state-changing requests. GET links only select views; no commands may be sent from the controller. The local operating-system user and its browser session are trusted.
* Fixed actions use a separate non-root Python worker with strict field validation, explicit local selection, bounded request size, timeout, and stdin-only parameters. There is no arbitrary command/script field, network listener in the worker, remote shell, elevated browser operation, new sudoers grant or uploaded kubeconfig. Initial host changes can require sudo, but occur before browser authorisation. Docker access itself can be highly privileged; it is the management user's existing authority, not controller authority.
* Registration is authenticated over verified HTTPS before any new namespaces or RBAC are created. Existing connector settings are matched by registration identity and controller origin; renewal and permissions also verify the original Kubernetes API endpoint and CA. GPU creation refuses pre-existing profiles and does not lower BPF hardening. Service changes are restricted to the matching generated local user unit.
* Checkpoints contain only action and status enums. Browser registration credentials, CA paths and context selections are not written to the checkpoint or included in worker arguments, URLs, raw logs or controller progress. Operational connector credentials remain in the existing private configuration. No additional model, prompt, output or workload data retention is introduced. Existing ZDR and private networking checks remain required.
* The assistant does not automatically remove failed namespaces or old clusters. Interrupted actions may leave resources already created; inspect actual state before retrying.

## Still intentionally local / advanced

The controller does not install a remote host helper. Initial host registration, root-level network/DNS changes and NVIDIA host preparation remain explicitly local. Private mesh capability configuration and the reviewed AI deployment/port-forward command remain advanced local workflows for this checkpoint. Future browser automation must use dedicated typed operations and enforce the existing mesh and ZDR checks rather than execute controller-produced shell commands. Existing CLI workflows remain supported.

## Browser form compatibility

The one-use authorisation redirect suppresses referrers. Authenticated setup pages use a same-origin referrer policy so ordinary native HTML form submissions retain their correct local Origin. Missing, null, foreign and forged origins, invalid CSRF tokens, and expired sessions are rejected with recovery guidance; no new permissions are granted. Test the actual no-JavaScript form in a disposable assistant with `python3 tests/provision_browser_smoke.py --chromium /path/to/chromium` (Playwright and Chromium required).
