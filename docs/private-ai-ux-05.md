# Private AI upgrade recovery and cancellation fixes

Based on ux-04. Pairing now distinguishes controller rejection, endpoint mismatch, rate limiting, TLS/network failures and local certificate/state errors. An explicitly selected verified CA can move without replacing the locally held candidate token. Legacy active identities are deliberately not silently rotated: reuse the original token or saved connector, or explicitly revoke and replace the registration while keeping the GPU cluster.

Generated GPU and model staging waits now fail on deleted, terminating or failed jobs instead of waiting for the full timeout. This does not implement a durable deployment executor; cancellation between staging completion and workload creation remains a race. Do not treat a stop request as proof of workload termination. No new privileges or ZDR changes.

Validation: local provisioning (31), pairing/recovery (7), worker and mocked launcher wait tests. Go regression blocked by unavailable webpush-go dependency and DNS. Live Kubernetes and upgrade reproduction not performed.
