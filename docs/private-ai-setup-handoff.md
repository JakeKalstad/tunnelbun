# Private AI setup handoff

**Historical checkpoint:** For current token-free secure pairing and restart recovery, use [Guided cluster and Private AI onboarding](ux-provisioning-unification.md).

The connector-specific launch command on the controller registration page
now passes the public registration coordinates and setup mode to the local
assistant. For example (replace the placeholders or copy the generated command):

```sh
make provision-local-gpu CONNECTOR=CONNECTOR_ID CONTROLLER=https://controller.example:8443 MODE=gpu REGISTER=1
```

For an already prepared GPU host, use the generated alternate
`make provision-local ... MODE=gpu REGISTER=1` command. Run it as the regular
management user. Paste the original registration token once at the hidden
terminal prompt; then open only the one-time printed authorisation link.
The local assistant opens the selected registration directly. Its GPU step
detects the existing dedicated workspace and does not recreate it.
A saved connector resumes using its existing private configuration.

The initial token is not put in the command, environment, browser URL,
helper page, logs or checkpoint. It is scoped to the selected registration,
retained in helper memory for retry, sent to the fixed worker via private
stdin only after local approval, and cleared after success or locking the
assistant. The worker verifies controller HTTPS using the trusted public CA.
The actual connector credential is saved by the existing scoped connector
installation after setup. No privileged operation is introduced; GPU host
preparation still requires local terminal consent.

For an already running bare assistant, authorise the browser using its
printed link, then open the registration-specific link from the original
controller registration tab. Paste the registration token into the local form
once. No connector ID or URL copying is necessary. A bare launch now shows
explicit recovery guidance rather than an empty connection form.

If a registration was never saved locally and you lost its original token,
revoke only the unused connector registration and register a replacement.
Do not delete the existing Minikube profile or kubeconfig. The controller
stores only the credential hash and cannot recover the original token.
If the registration was saved, reuse it instead.

Pending browser operations automatically refresh and a successful local
connection offers a link back to the controller; the controller must still
report a fresh healthy connector before deployment. Live NVIDIA, Minikube
and Kubernetes validation stays on the management host.
