#!/usr/bin/env bash
# Sign a fixed set of release artifacts with an explicitly selected GPG key.
set -euo pipefail
if [[ $# != 2 ]]; then echo 'Usage: sign-release.sh RELEASE_DIRECTORY SIGNING_KEY_FINGERPRINT' >&2; exit 2; fi
cd -- "$1"
key=$2
[[ $key =~ ^[A-Fa-f0-9]{40,64}$ ]] || { echo 'Use a full key fingerprint' >&2; exit 2; }
files=(tunnelbun tunnelbunctl tunnelbunctl-linux-amd64.tar.gz tunnelbunctl-linux-arm64.tar.gz)
for f in "${files[@]}"; do [[ -f $f && ! -L $f ]] || exit 1; done
[[ ! -e SHA256SUMS && ! -L SHA256SUMS && ! -e SHA256SUMS.asc && ! -L SHA256SUMS.asc ]] || { echo 'Manifest already exists' >&2; exit 1; }
(umask 077; set -o noclobber; sha256sum -- "${files[@]}" > SHA256SUMS)
gpg --local-user "$key" --armor --detach-sign --output SHA256SUMS.asc SHA256SUMS
