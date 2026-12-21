#!/usr/bin/env bash
# Fail on any reachable source or binary vulnerability, unavailable scanner,
# stale artifact, or scanner/network error. Never use JSON mode for exit gating.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
command -v govulncheck >/dev/null || { echo 'Install pinned govulncheck: make security-tools' >&2; exit 1; }
go mod verify
govulncheck -version
CGO_ENABLED=1 govulncheck ./...
CGO_ENABLED=0 govulncheck ./cmd/tunnelbunctl ./internal/agent ./pkg/...
if [[ ${1:-} == --binaries ]]; then
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  for f in bin/tunnelbun bin/tunnelbunctl bin/tunnelbunctl-linux-amd64.tar.gz bin/tunnelbunctl-linux-arm64.tar.gz; do
    [[ -f $f && ! -L $f ]] || { echo "Missing release artifact $f" >&2; exit 1; }
  done
  govulncheck -mode=binary bin/tunnelbun
  govulncheck -mode=binary bin/tunnelbunctl
  for arch in amd64 arm64; do
    tar -xOzf "bin/tunnelbunctl-linux-$arch.tar.gz" tunnelbunctl > "$work/$arch"
    govulncheck -mode=binary "$work/$arch"
  done
elif [[ $# != 0 ]]; then
  echo 'Usage: release-scan.sh [--binaries]' >&2; exit 2
fi
