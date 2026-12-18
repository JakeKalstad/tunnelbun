#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
mode=${1:-run}
export STATE_FILE=${STATE_FILE:-"$PWD/data/state.sqlite3"}
export DATABASE_DRIVER=${DATABASE_DRIVER:-sqlite}
case "$DATABASE_DRIVER" in
  sqlite) [[ -z ${DATABASE_DSN_FILE:-} ]] || { echo 'DATABASE_DSN_FILE requires postgres' >&2; exit 1; } ;;
  postgres) [[ -n ${DATABASE_DSN_FILE:-} ]] || { echo 'Set DATABASE_DSN_FILE to a private DSN file' >&2; exit 1; } ;;
  *) echo 'Unsupported DATABASE_DRIVER' >&2; exit 1 ;;
esac
export BOOTSTRAP_USER=${BOOTSTRAP_USER:-admin}
mkdir -p data "$(dirname "$STATE_FILE")"
chmod 700 data
if [[ "$mode" == reset ]]; then
  tmp=$(mktemp "$(dirname "$STATE_FILE")/.reset-password.XXXXXX")
  trap 'rm -f "$tmp"' EXIT
  read -rsp 'New administrator password (12+ bytes): ' pw; echo
  [[ ${#pw} -ge 12 ]] || { echo 'Password too short' >&2; exit 1; }
  read -rsp 'Confirm password: ' confirm; echo
  [[ "$pw" == "$confirm" ]] || { echo 'Passwords do not match' >&2; exit 1; }
  printf %s "$pw" > "$tmp"; unset pw confirm
  RESET_PASSWORD_FILE="$tmp" ./bin/tunnelbun reset-password
  exit
fi
if [[ $(systemctl show tunnelbun.service -p LoadState --value 2>/dev/null || true) == loaded ]]; then
  echo "Installed Tunnelbun service exists. Use make status / make upgrade; do not start a second controller." >&2; exit 1
fi
if [[ -x /usr/local/bin/tunnelbunctl && -x bin/tunnelbunctl ]] && [[ $(/usr/local/bin/tunnelbunctl version 2>&1) != $(bin/tunnelbunctl version) ]]; then
  echo "WARNING: installed agent differs from this checkout. Run make upgrade in another terminal before onboarding or reporting." >&2
fi
export LOCAL_MODE=true
export LAN_HOST=${LAN_HOST:-"$(hostname -s | tr '[:upper:]' '[:lower:]').local"}
export LAN_PORT=${LAN_PORT:-8443}
export MDNS_ADVERTISE=true
unset BASE_URL LISTEN_ADDR
if [[ "$LAN_HOST" != *.local ]]; then echo 'Development setup requires a .local mDNS hostname' >&2; exit 1; fi
if ! command -v avahi-resolve >/dev/null || ! command -v qrencode >/dev/null; then
  echo 'Install local discovery/QR dependencies: sudo apt install avahi-daemon avahi-utils libnss-mdns qrencode' >&2; exit 1
fi
if ! avahi-resolve -4 -n "$LAN_HOST"; then echo "Cannot resolve $LAN_HOST. Start Avahi and configure its hostname to match LAN_HOST; see docs/local." >&2; exit 1; fi
if [[ ! -e "$STATE_FILE" && ! -e "$STATE_FILE.relational-installation" ]]; then
  export BOOTSTRAP_PASSWORD_FILE=${BOOTSTRAP_PASSWORD_FILE:-"$(dirname "$STATE_FILE")/bootstrap-password"}
  if [[ ! -s "$BOOTSTRAP_PASSWORD_FILE" ]]; then
    read -rsp 'Initial administrator password (12+ bytes): ' pw; echo
    [[ ${#pw} -ge 12 ]] || { echo 'Password too short' >&2; exit 1; }
    read -rsp 'Confirm password: ' confirm; echo
    [[ "$pw" == "$confirm" ]] || { echo 'Passwords do not match' >&2; exit 1; }
    printf %s "$pw" > "$BOOTSTRAP_PASSWORD_FILE"; unset pw confirm
  fi
  chmod 600 "$BOOTSTRAP_PASSWORD_FILE"
else
  echo 'Existing identity registry: use existing password or stop Tunnelbun and run make reset-password.'
fi
echo "Open https://$LAN_HOST:$LAN_PORT after trusting the CA shown at startup."
exec ./bin/tunnelbun
