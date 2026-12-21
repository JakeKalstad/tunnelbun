#!/usr/bin/env bash
# Sign only the fixed release files; never publish an unsigned manifest.
set -euo pipefail
if [[ $# != 2 ]]; then echo 'Usage: sign-release.sh RELEASE_DIRECTORY SIGNING_KEY_FINGERPRINT' >&2; exit 2; fi
cd -- "$1"
key=$2
[[ $key =~ ^([A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$ ]] || { echo 'Use a full key fingerprint' >&2; exit 2; }
files=(tunnelbun tunnelbunctl tunnelbunctl-linux-amd64.tar.gz tunnelbunctl-linux-arm64.tar.gz)
for f in "${files[@]}"; do [[ -f $f && ! -L $f ]] || { echo "Missing or unsafe release file: $f" >&2; exit 1; }; done
[[ ! -e SHA256SUMS.asc && ! -L SHA256SUMS.asc && ! -L SHA256SUMS ]] || { echo 'Existing signature or unsafe manifest' >&2; exit 1; }
existing=0
if [[ -e SHA256SUMS ]]; then
  [[ -f SHA256SUMS ]] || exit 1
  existing=1
fi
tmp=$(mktemp -d .sign-release.XXXXXXXX)
linked=0
success=0
cleanup() {
  if (( linked && ! success )); then
    [[ SHA256SUMS.asc -ef "$tmp/SHA256SUMS.asc" ]] && rm -f -- SHA256SUMS.asc
  fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
(umask 077; sha256sum -- "${files[@]}" > "$tmp/SHA256SUMS")
if (( existing )); then cmp -- SHA256SUMS "$tmp/SHA256SUMS"; fi
gpg --local-user "$key" --armor --detach-sign --output "$tmp/SHA256SUMS.asc" "$tmp/SHA256SUMS"
# Recheck all bytes before publication, even if signing took time.
sha256sum --strict -c "$tmp/SHA256SUMS"
# No clobber. Publish the detached signature first, then its manifest.
ln -- "$tmp/SHA256SUMS.asc" SHA256SUMS.asc
linked=1
if (( existing )); then
  cmp -- SHA256SUMS "$tmp/SHA256SUMS"
else
  ln -- "$tmp/SHA256SUMS" SHA256SUMS
fi
success=1
