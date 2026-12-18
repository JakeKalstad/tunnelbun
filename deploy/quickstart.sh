#!/usr/bin/env bash
# Run as your normal sudo-capable user from a trusted Tunnelbun source checkout.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $EUID != 0 ]] || { echo 'Run as your normal sudo-capable user, not root.' >&2; exit 1; }
command -v apt-get >/dev/null || { echo 'Quickstart supports Debian/Ubuntu with systemd.' >&2; exit 1; }
[[ -d /run/systemd/system ]] || { echo 'Run on a Linux host with systemd.' >&2; exit 1; }
missing=()
for pair in make:make python3:python3 go:golang-go gcc:gcc pkg-config:pkg-config; do
  command -v "${pair%%:*}" >/dev/null || missing+=("${pair#*:}")
done
if ! dpkg-query -W -f='${Status}' libsqlite3-dev 2>/dev/null | grep -qx 'install ok installed'; then missing+=(libsqlite3-dev); fi
if ((${#missing[@]})); then
  sudo apt-get update
  sudo apt-get install -y "${missing[@]}"
fi
# Do not replace an existing Go toolchain.
go_version=$(go env GOVERSION)
if [[ ! $go_version =~ ^go([0-9]+)\.([0-9]+) ]] || (( BASH_REMATCH[1] < 1 || (BASH_REMATCH[1] == 1 && BASH_REMATCH[2] < 23) )); then
  echo "Go 1.23+ required (found $go_version). Install from https://go.dev/dl/ and retry." >&2
  exit 1
fi
exec make install
