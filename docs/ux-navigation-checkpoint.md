# UX navigation checkpoint

Based on the persistent-connectors release. This checkpoint improves navigation and selection, not host provisioning authority.

- Private AI carries non-secret deployment preferences through GPU setup and cluster registration. The return path always requires normal review again; no launch or approval state is carried.
- A unique reporting GPU-ready cluster is preferred for new Private AI deployments, within the requested network/target scope. Explicit choices win. Management mode retains the existing selection rules.
- Application management has a connection selector, with status cards under a disclosure section.
- Access rules require an explicit source and destination rather than silently selecting the first devices.
- Device onboarding removes a redundant change-network link and corrects the Android placeholder.

Preferences are carried in URLs/forms, not a durable provisioning database. Unsubmitted form edits are not retained. Do not put secrets into deployment preference fields. Existing local approval and credential boundaries remain unchanged.

## Remaining

Restricted host provisioning helper, secure pairing, durable job state, automatic namespace ownership cleanup and live browser/host integration remain outstanding. ESP32 work is deferred.
