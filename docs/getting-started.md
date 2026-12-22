# Install and sign in

[Handbook](README.md) · [Networking](networking.md) · [Operations](operations.md)

> **Start here:** a clean Linux host is enough. No GPU, cluster or VPN account required. You are done when the HTTPS dashboard opens, you can sign in and the controller health checks pass.

## 1. Prepare a host

Use a trusted Debian/Ubuntu Linux machine with systemd, sudo and access to the
dependency repositories. A laptop or dedicated server is sufficient for
development and staging. A Kubernetes cluster, GPU or Pipkin is not required
to install the controller. Choose a stable hostname: the HTTPS address is
also the OIDC issuer and changing it affects clients.

On a fresh host, from the extracted source checkout:

```sh
./deploy/quickstart.sh
```

Follow the terminal prompts. The installer builds and installs the controller
and agents, initializes the supported relational database and creates the
local TLS authority. Use the printed administrator credentials and address.
For an existing supported installation, use `make upgrade`, not a second
installation. See [database requirements](dual-database.md).

## 2. Trust the controller

The usual address is `https://<hostname>.local:8443`. Verify the certificate
fingerprint on the controller machine:

```sh
openssl x509 -in /usr/local/share/tunnelbun/ca.crt -noout -fingerprint -sha256
```

Transfer only the verified public CA certificate to each intended client.
On Debian/Ubuntu, when you trust the fingerprint:

```sh
sudo install -m 0644 /usr/local/share/tunnelbun/ca.crt /usr/local/share/ca-certificates/tunnelbun.crt
sudo update-ca-certificates
```

On phones or browsers with separate trust stores, import the same public CA
using their certificate settings. Do not bypass certificate validation or
replace the hostname with an IP address: that can break TLS and OIDC.
mDNS is local-link discovery; it is not automatically available over the
internet. Configure a reachable, stable DNS origin for deployments that
require remote HTTPS.

## 3. Sign in and choose a goal

Open the installer URL and sign in as `admin`. Open **Security** and enroll
an authenticator before granting other users access. Read the
[identity guide](identity-security.md).

![Home dashboard](assets/screenshots/overview.png)

| Navigation | Purpose |
|---|---|
| Home / Guided setup | Start common user workflows |
| Networks | Networks, All devices, Gateway capabilities, Browsing protection, Network access |
| Compute & Apps | Kubernetes clusters, Applications, App catalogue, Set up Private AI, Agents |
| AI assistants & automation | Access keys and agent integrations |
| Administration | People & access, Data retention, RTC relay, Operations, Activity log |
| Share access / Security | Invitations and account protection |

On a narrow screen, expand **Navigation** to find these same pages. Ordinary
users see only authorized actions and their own devices.

## Mobile DNS

When traveling, a .local controller name may not resolve on mobile data even when the tunnel is working. Check the actual WireGuard endpoint first and then the gateway DNS. Do not use an untrusted IP or certificate exception. See [networking and mobile access](networking.md#connect-a-phone-or-computer) for the next steps.

## 4. Check the installation

```sh
make status
make doctor VERBOSE=1
```

The controller should be running and its HTTPS page should be accessible from
the intended clients. A successful login does not prove WireGuard, DNS or GPU
workloads are ready. Verify each feature using its guide.

If sign-in fails, examine controller logs:

```sh
sudo journalctl -u tunnelbun -n 50 --no-pager
```

For password recovery, use `make reset-password` on the trusted host;
MFA is not disabled by a password reset. Do not reset or uninstall an
installation merely to repair TLS or a stale connection.

## What next?

[Connect your first device](connect-device.md) or [set up Private AI](v1-ai-quickstart.md). If the installation is not ready, [find the symptom](troubleshooting.md).
