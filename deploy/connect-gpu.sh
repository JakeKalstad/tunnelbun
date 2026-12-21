#!/usr/bin/env bash
# Run as the local management user; never pass tokens as arguments.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if [[ ( $# != 4 && $# != 5 ) || ( $# == 5 && "$5" != --guided ) || "$1" != --connector-id || "$3" != --controller || ! "$2" =~ ^[A-Za-z0-9_-]{43}$ ]]; then
    echo 'Use the connection-specific GPU command shown after registration in Tunnelbun.' >&2
    exit 2
fi
profile=tunnelbun-gpu
kube="$HOME/.kube/tunnelbun-$profile.config"
if [[ ! -f "$kube" ]]; then
    echo "The existing AI workspace must be prepared and verified before connecting. Return to guided setup." >&2
    exit 1
else
    echo 'Checking existing GPU cluster (no recreation).'
    python3 deploy/gpu-setup.py --context "$profile" --kubeconfig "$kube" verify-local
fi
args=(--connector-id "$2" --controller "$4" --context "$profile" --kubeconfig "$kube" --gpu-inventory)
if [[ $# == 5 ]]; then args+=(--guided); fi
exec python3 deploy/cluster-apps.py "${args[@]}" connect
