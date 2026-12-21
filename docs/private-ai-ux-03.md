# Private AI UX checkpoint 03

Workspace tracking now persists as connector-scoped namespace metadata in the network repository. The new additive `ai_workspace_watches` table is created on fresh bootstrap or after the existing installation is claimed on startup. Tracking and audit changes commit together. Existing installations require database DDL permission for this one-time additive change; back up before upgrading. No schema version change. Old memory-only watches cannot be recovered after restart; track them once again if necessary.

The controller restores tracked names on authenticated connector polls, but never restores readiness observations. The management screen lists tracked workspaces whose connector is unavailable and provides a connection recovery link and metadata-only forget action. Forgetting is not stopping. Revocation clears tracked metadata. No model contents, credentials, prompts or logs are persisted by this feature.

Validation: Go core suite passed, 38 Python provisioning tests passed, SQLite DDL and foreign-key cascade smoke passed. Full control/relational Go suites blocked by missing webpush-go dependency and DNS restrictions. PostgreSQL migration, live controller restart, browser and GPU acceptance not verified. Added regression tests for repository row mutations and fresh report requirements, pending full Go test execution.

Remaining: durable typed provisioning jobs and deployment cancellation, secure token pairing, discovery of untracked Kubernetes workloads, managed private application access. Existing terminal deployment remains required. No new host permissions or arbitrary remote execution introduced.
