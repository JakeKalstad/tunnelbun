#!/usr/bin/env bash
# Run against a disposable SQLite database; no live controller or root needed.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
export TUNNELBUN_SCALE_COUNTS="${1:-100,1000,5000}"
export TUNNELBUN_SCALE_CONCURRENCY="${2:-32}"
export TUNNELBUN_SCALE_TRANSPORT="${3:-tcp}"
exec go test -count=1 -timeout=20m -v ./cmd/tunnelbun -run '^TestControlPlaneScale$'
