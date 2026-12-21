# Durable cancellation marker

The local lifecycle stop command records cancellation on the managed namespace before deleting staging/probe jobs or stopping workloads. Launchers check that marker before GPU probing, after probing, after staging job creation and before/after activation. API errors fail closed. A cancelled initial launch requires a new workspace; explicit resume of existing standard deployments remains available. Existing namespaces need no migration. This is not a durable deployment executor: process death between a check and a Kubernetes mutation can still leave resources. No automatic replay or claim of atomic cancellation is made.

Validation: three shell simulation regressions; Go control tests blocked by unavailable webpush-go dependency. Live Kubernetes not tested.
