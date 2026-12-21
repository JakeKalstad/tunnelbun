#!/usr/bin/env bash
# Verify exact signer and all four regular artifacts in a private staging dir.
set -euo pipefail
if [[ $# != 3 ]]; then echo 'Usage: verify-release.sh RELEASE_DIRECTORY TRUSTED_PUBLIC_KEY_FILE EXPECTED_FINGERPRINT' >&2; exit 2; fi
keyfile=$(realpath -- "$2")
fingerprint=${3^^}
[[ $fingerprint =~ ^([A-F0-9]{40}|[A-F0-9]{64})$ ]] || { echo 'Use a full independently verified fingerprint' >&2; exit 2; }
cd -- "$1"
files=(tunnelbun tunnelbunctl tunnelbunctl-linux-amd64.tar.gz tunnelbunctl-linux-arm64.tar.gz SHA256SUMS SHA256SUMS.asc)
for f in "${files[@]}"; do [[ -f $f && ! -L $f ]] || { echo "Missing or unsafe release file: $f" >&2; exit 1; }; done
home=$(mktemp -d)
chmod 0700 "$home"
trap 'rm -rf -- "$home"' EXIT
gpg --homedir "$home" --no-options --batch --import "$keyfile" >/dev/null
# VALIDSIG carries the actual signing fingerprint and primary fingerprint.
# Pin either the independently verified primary or the exact signing subkey.
gpg --homedir "$home" --no-options --batch --status-fd 1 --verify SHA256SUMS.asc SHA256SUMS > "$home/status"
awk -v expected="$fingerprint" '
  /\[GNUPG:\] VALIDSIG / { if ($3 == expected || $NF == expected) valid++; else wrong++ }
  /\[GNUPG:\] (BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG|KEYREVOKED|SIGEXPIRED|KEYEXPIRED) / { bad++ }
  END { exit !(valid == 1 && wrong == 0 && bad == 0) }
' "$home/status"
# Only exact manifest paths are allowed; reject traversal, duplicates or omission.
python3 - <<'PY'
import pathlib,re,sys
expected={'tunnelbun','tunnelbunctl','tunnelbunctl-linux-amd64.tar.gz','tunnelbunctl-linux-arm64.tar.gz'}
lines=pathlib.Path('SHA256SUMS').read_bytes().splitlines()
seen=set()
for line in lines:
    m=re.fullmatch(rb'[a-fA-F0-9]{64} [ *]([a-zA-Z0-9.-]+)',line)
    if not m: sys.exit('Invalid manifest entry')
    name=m[1].decode()
    if name not in expected or name in seen: sys.exit('Unexpected or duplicate manifest member')
    seen.add(name)
if seen!=expected: sys.exit('Incomplete manifest')
PY
sha256sum --strict -c SHA256SUMS
