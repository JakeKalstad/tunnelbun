# Tunnelbun handbook

This is the current user and operator documentation for the schema-5, UX-31
source. Start with your goal rather than the implementation component.

![Home dashboard with guided setup and common tasks](assets/screenshots/overview.png)

## Use Tunnelbun

1. [Install and sign in](getting-started.md) — from source to a trusted HTTPS controller.
2. [Connect a device](connect-device.md) — phone, desktop, TV or an invitation.
3. [Networks, devices and remote access](networking.md) — connect devices, configure a gateway, filter DNS, and grant access to services.
4. [Compute & Apps](cluster-applications.md) — create or connect Kubernetes, find deployed applications, publish and remove them.
5. [Private AI and retention](v1-ai-quickstart.md) — prepare a GPU workspace, deploy Pipkin/vLLM, resume and clean up.
6. [Agents](automation.md) — interactive isolation, managed workloads and execution hosts.
7. [REST and MCP](controller-automation.md) — scoped keys, discovery, API calls and agent integrations.
8. [Messages & calls](device-messaging.md) — secure invitations, messaging and relay troubleshooting.

## Operate Tunnelbun

- [Get unstuck](troubleshooting.md): choose your exact symptom and the safest repair.

- [Identity and security](identity-security.md): accounts, MFA, OIDC and revocation.
- [Operations and removal](operations.md): observability, upgrades, repair, backup and complete owned-resource cleanup.
- [Database and disaster recovery](dual-database.md): SQLite/PostgreSQL, consistency and recovery.
- [Confinement and GPU reference](managed-gpu.md): runtime isolation and hardware prerequisites.
- [End-to-end acceptance](user-acceptance.md): real-process scenarios, live tests and reports.
- [Production readiness](production-readiness.md): necessary release gates and current limitations.

The source checkout's [development guide](../DEVELOPMENT.md) has build and
contribution commands. In the running controller, **Documentation** also
opens the built-in handbook.

## Same guides inside Tunnelbun

Open **Documentation** from the controller. Search actual error wording or choose a goal. Click a result to jump into the matching guide section. The server renders these same Markdown files, so there is no second documentation copy.

![Built-in searchable handbook](assets/screenshots/handbook.png)

![Search results jump to the matching section](assets/screenshots/handbook-search.png)

![A guide includes navigation, completion criteria and the relevant product action](assets/screenshots/handbook-guide.png)

Screenshots throughout this handbook show the actual server-rendered interface
with a disposable fixture installation (not production observations). They
illustrate navigation and controls, not proof of working infrastructure. The
controller's ordinary deployment requires verified HTTPS; screenshots were
captured on an isolated local HTTP fixture without live GPU or cluster devices.
