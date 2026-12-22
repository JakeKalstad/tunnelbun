# Compute inventory navigation

The Kubernetes landing page now projects registered connector identities and tracked AI workspaces. Applications shows cross-connector generic applications and AI workspaces. The catalogue is independently browsable and delegates configuration to the existing authorised routes. No new execution permissions or storage schema are introduced.

A connector is a scoped namespace registration, not proof of a unique physical cluster. Multiple registrations may refer to the same cluster; this pass deliberately does not merge them based on names or endpoints. Unregistered clusters are still shown through the existing host inventory workflow. Workspace controls remain on the existing lifecycle page. No new access proxy or persistent deployment executor is introduced.

Validation: standalone Go template parsing and rendering with representative view fixtures passed; full package tests require the webpush-go dependency unavailable in this environment. Run `go test ./internal/control` locally, then check /clusters, /applications and /catalogue with an existing AI workspace and ZDR enabled and disabled.
