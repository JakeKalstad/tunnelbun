#!/usr/bin/env bash
# Standard Linux host installation, non-destructive upgrades and diagnostics.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mode=${1:-doctor}
unit_dir=/etc/systemd/system
control_env=/etc/tunnelbun/control.env
state_dir=/var/lib/tunnelbun
agent_dir=/var/lib/tunnelbun-agent
installed_dir=/usr/local/bin
fail() { echo "Tunnelbun: $*" >&2; exit 1; }
loaded() { [[ $(systemctl show "$1" -p LoadState --value 2>/dev/null || true) == loaded ]]; }
active() { systemctl is-active --quiet "$1"; }
was_running() { case $(systemctl show "$1" -p ActiveState --value) in active|activating|reloading) return 0;; *) return 1;; esac; }
version_of() { if [[ -x "$1" ]]; then "$1" version 2>&1 || true; else echo 'not installed'; fi; }
versions() {
  for name in tunnelbun tunnelbunctl; do
    echo "$name (checkout): $(version_of "bin/$name")"
    echo "$name (installed): $(version_of "$installed_dir/$name")"
    local pid
    pid=$(systemctl show "$name.service" -p MainPID --value 2>/dev/null || true)
    if [[ $pid =~ ^[1-9][0-9]*$ ]]; then
      echo "$name (service PID $pid): $(readlink "/proc/$pid/exe" 2>/dev/null || echo 'executable not readable without privileges')"
    fi
  done
}
check_agent() {
  [[ -x bin/tunnelbunctl ]] || fail 'Build the agent first: make agent'
  [[ -x "$installed_dir/tunnelbunctl" ]] || fail 'Agent not installed. Use Guided setup in the dashboard.'
  local expected actual
  expected=$(bin/tunnelbunctl version)
  actual=$("$installed_dir/tunnelbunctl" version)
  [[ $actual == "$expected" ]] || fail "Agent version mismatch. Checkout: $expected; installed: $actual. Run make upgrade, restart any development controller, then retry. No re-enrolment needed."
  local pid
  pid=$(systemctl show tunnelbunctl.service -p MainPID --value 2>/dev/null || true)
  if [[ $pid =~ ^[1-9][0-9]*$ ]]; then
    sudo cmp -s "/proc/$pid/exe" "$installed_dir/tunnelbunctl" || fail "Running agent differs from installed binary (or cannot be inspected). Run make upgrade or restart tunnelbunctl.service, then retry."
  fi
}
standard_unit() {
  local path
  path=$(systemctl show "$1" -p FragmentPath --value)
  [[ $path == "$unit_dir/$1" ]] || fail "$1 uses a custom unit ($path). Review and upgrade manually; no changes made."
}
# Copy into a temporary file on the destination filesystem, then rename. Never truncate running binaries.
put() {
  local mode=$1 src=$2 dst=$3 tmp
  tmp=$(sudo mktemp "${dst}.tunnelbun.XXXXXX")
  if ! sudo install -o root -g root -m "$mode" "$src" "$tmp" || ! sudo mv -fT "$tmp" "$dst"; then
    sudo rm -f "$tmp"; fail "Could not install $dst"
  fi
}
put_unit() {
  local unit=$1 dest="$unit_dir/$1"
  if sudo test -e "$dest" && ! sudo cmp -s "deploy/$unit" "$dest"; then
    echo "Preserving locally modified $dest. Compare with deploy/$unit if required."
  else
    put 0644 "deploy/$unit" "$dest"
  fi
}
packages() {
  local missing=() pkg
  for pkg in gcc libsqlite3-dev avahi-daemon avahi-utils libnss-mdns qrencode curl ca-certificates openssl wireguard-tools iproute2 nftables dnsmasq-base; do
    [[ $(dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null || true) == 'install ok installed' ]] || missing+=("$pkg")
  done
  if ((${#missing[@]})); then
    sudo apt-get update
    sudo apt-get install -y "${missing[@]}"
  fi
  sudo systemctl enable --now avahi-daemon.service
}
check_host() {
  [[ $EUID != 0 ]] || fail 'Run make as your normal sudo-capable user, not root.'
  [[ -d /run/systemd/system ]] || fail 'A Linux host running systemd is required.'
  command -v sudo >/dev/null || fail 'sudo is required.'
  sudo -v
}
controller_files() {
  sudo install -d -o root -g root -m 0755 /usr/local/share/tunnelbun
  sudo install -d -o root -g root -m 0755 /usr/local/share/tunnelbun/agents
  put 0755 bin/tunnelbun "$installed_dir/tunnelbun"
  for arch in amd64 arm64; do
    put 0644 "bin/tunnelbunctl-linux-$arch.tar.gz" "/usr/local/share/tunnelbun/agents/tunnelbunctl-linux-$arch.tar.gz"
  done
  put_unit tunnelbun.service
}
# Publish only the public CA; keep the authority and controller state private.
publish_ca() {
  local dest=/usr/local/share/tunnelbun/ca.crt
  sudo install -d -o root -g root -m 0755 /usr/local/share/tunnelbun
  put 0644 "$state_dir/tls/ca.crt" "$dest"
  echo "Public CA: $dest — transfer securely and verify this fingerprint:"
  if ! openssl x509 -in "$dest" -noout -fingerprint -sha256; then
    echo 'Controller installation is retained. Public CA is not readable by your user; check directory traversal permissions with namei -l /usr/local/share/tunnelbun/ca.crt.' >&2
    return 1
  fi
}
agent_files() {
  put 0755 bin/tunnelbunctl "$installed_dir/tunnelbunctl"
  put 0755 deploy/tunnelbun-dns-refresh /usr/local/sbin/tunnelbun-dns-refresh
  # Upgrade only an already installed/opted-in execution host poller.
  if [[ -f /usr/local/lib/tunnelbun/execution-host.py ]]; then
    put 0755 deploy/execution-host.py /usr/local/lib/tunnelbun/execution-host.py
  fi
  put_unit tunnelbunctl.service
  for unit in tunnelbun-dns.service tunnelbun-dns-refresh.service tunnelbun-dns-refresh.timer tunnelbun-mdns-overlay.service; do
    put_unit "$unit"
  done
}
assert_active() {
  if ! active "$1"; then
    sudo journalctl -u "$1" -n 20 --no-pager >&2 || true
    fail "$1 did not remain active. State preserved; inspect logs and retry."
  fi
}
upgrade() {
  check_host
  local ctrl=0 ag=0 cli=0 ctrl_active=0 ag_active=0 dns_active=0 timer_active=0 turn_active=0
  if loaded tunnelbun.service; then
    standard_unit tunnelbun.service; ctrl=1
    sudo test -f "$control_env" || fail "Missing $control_env; restore your existing configuration."
    sudo test -f "$state_dir/state.sqlite3.relational-installation" || fail 'Upgrade requires an initialized relational controller; use a fresh development installation. No services changed.'
    sudo test -f "$state_dir/state.sqlite3.identity-key" || fail 'Missing identity encryption key; restore matching key or use a fresh development installation.'
    if sudo grep -Fxq 'DATABASE_DRIVER=postgres' "$control_env"; then
      sudo test ! -e "$state_dir/state.sqlite3" && sudo test -f "$state_dir/database-dsn" && sudo grep -Fxq "DATABASE_DSN_FILE=$state_dir/database-dsn" "$control_env" || fail 'Nonstandard PostgreSQL state or DSN path; review manually.'
    else
      sudo test -f "$state_dir/state.sqlite3" || fail 'Missing relational SQLite database; restore matching backup.'
    fi
    sudo grep -Fxq "STATE_FILE=$state_dir/state.sqlite3" "$control_env" || fail 'Nonstandard controller database path; review and upgrade manually.' 
  fi
  if loaded tunnelbunctl.service; then
    standard_unit tunnelbunctl.service; ag=1
    sudo test -f "$agent_dir/node.json" || fail 'No standard agent state; use the dashboard upgrade for legacy or custom state.'
    if sudo test -e "$state_dir/node.json"; then fail 'Both legacy and current enrolment paths exist. Resolve before upgrading.'; fi
  fi
  if [[ -x "$installed_dir/tunnelbunctl" ]]; then cli=1; fi
  if (( !ctrl && !ag && !cli )); then
    echo 'No standard installed services. Checkout binaries and bundles rebuilt. Restart make dev if running, or run make install for a new host.'
    return
  fi
  if ((ctrl)); then was_running tunnelbun.service && ctrl_active=1 || true; fi
  if ((ag)); then
    was_running tunnelbunctl.service && ag_active=1 || true
    active tunnelbun-dns.service && dns_active=1 || true
    active tunnelbun-dns-refresh.timer && timer_active=1 || true
    active tunnelbun-turn.service && turn_active=1 || true
    if ((turn_active && ag_active)); then sudo systemctl stop tunnelbun-turn.service; fi
    if ((timer_active)); then sudo systemctl stop tunnelbun-dns-refresh.timer; fi
    if loaded tunnelbun-dns-refresh.service; then sudo systemctl stop tunnelbun-dns-refresh.service; fi
    sudo systemctl stop tunnelbunctl.service
  fi
  if ((ctrl)); then sudo systemctl stop tunnelbun.service; fi
  if ((ctrl)); then controller_files; fi
  if ((ag)); then agent_files; elif ((cli)); then put 0755 bin/tunnelbunctl "$installed_dir/tunnelbunctl"; fi
  sudo systemctl daemon-reload
  if ((ctrl_active)); then sudo systemctl start tunnelbun.service; assert_active tunnelbun.service; fi
  if ((ctrl)) && sudo test -s "$state_dir/tls/ca.crt"; then
    publish_ca || echo "Warning: public CA export needs attention; see diagnostic above." >&2
  fi
  if ((ag_active)); then sudo systemctl start tunnelbunctl.service; assert_active tunnelbunctl.service; fi
  if ((ag_active && (dns_active || turn_active))); then
    if sudo "$installed_dir/tunnelbunctl" wait-tunnel; then
      if ((dns_active)); then
        if sudo systemctl start tunnelbun-dns-refresh.service && sudo systemctl start tunnelbun-dns.service; then echo 'DNS resolver restored.'; else echo 'Warning: DNS recovery failed; run make dns-repair.' >&2; fi
      fi
      if ((turn_active)); then sudo systemctl start tunnelbun-turn.service || echo 'Warning: relay recovery failed; run make turn-check.' >&2; fi
    else echo 'Warning: tunnel not ready; dependent services need attention. Run make doctor.' >&2; fi
  fi
  if ((timer_active)); then sudo systemctl start tunnelbun-dns-refresh.timer; fi
  echo 'Upgrade complete. State, CA, keys, configuration and systemd drop-ins preserved.'
  if ((!ctrl)); then echo 'Development controller: restart make dev to load the rebuilt binary and matching bundles.'; fi
  versions
}
read_password() {
  local confirm
  [[ -t 0 ]] || fail 'An interactive terminal is required for the administrator password.'
  read -rsp 'New administrator password (12+ bytes): ' password; echo
  local size
  size=$(printf %s "$password" | wc -c)
  ((size >= 12 && size <= 1024)) || fail 'Password must contain 12–1024 bytes.'
  read -rsp 'Confirm password: ' confirm; echo
  [[ $password == "$confirm" ]] || fail 'Passwords do not match.'
}
install_host() {
  local driver=${DATABASE_DRIVER:-sqlite} dsn_source=${DATABASE_DSN_FILE:-}
  case "$driver" in
    sqlite) [[ -z "$dsn_source" ]] || fail 'DATABASE_DSN_FILE requires DATABASE_DRIVER=postgres.' ;;
    postgres) [[ -n "$dsn_source" && -f "$dsn_source" && ! -L "$dsn_source" && -r "$dsn_source" ]] || fail 'PostgreSQL requires a readable private DATABASE_DSN_FILE for a dedicated empty database.'
      [[ $(stat -c '%a' -- "$dsn_source") == 600 ]] || fail 'DATABASE_DSN_FILE must have mode 0600.' ;;
    *) fail 'Unsupported DATABASE_DRIVER; use sqlite or postgres.' ;;
  esac
  [[ -z ${DATABASE_FORMAT:-} ]] || fail 'Unset removed DATABASE_FORMAT setting.'
  check_host
  if loaded tunnelbun.service; then
    echo 'Existing installed controller detected; upgrading instead of creating a new identity.'
    make build; upgrade; return
  fi
  [[ ! -e data/identity.json && ! -e data/state.json && ! -e data/state.sqlite3 && ! -e data/state.sqlite3.initialized && ! -e data/state.sqlite3.relational-installation ]] || fail 'Existing development state found. Continue with make dev and make upgrade; automatic migration to systemd is not supported.'
  if sudo test -e "$state_dir/identity.json" || sudo test -e "$state_dir/state.json" || sudo test -e "$state_dir/state.sqlite3" || sudo test -e "$state_dir/state.sqlite3.initialized" || sudo test -e "$state_dir/state.sqlite3.relational-installation" || sudo test -e "$control_env"; then
    fail 'Existing system controller state/configuration found without a loaded service. Restore the service manually rather than creating a second identity.'
  fi
  packages
  local host=${LAN_HOST:-$(hostname -s | tr '[:upper:]' '[:lower:]').local} port=${LAN_PORT:-8443}
  [[ $host =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.local$ ]] || fail 'LAN_HOST must be an advertised single-label .local hostname.'
  [[ $port =~ ^[0-9]{1,5}$ ]] && ((10#$port >= 1024 && 10#$port <= 65535)) || fail 'LAN_PORT must be between 1024 and 65535.'
  avahi-resolve -4 -n "$host" || fail "$host is not advertised by Avahi. Use the existing hostname or configure Avahi first."
  # Ensure the resolved address belongs to this host, not a namesake.
  local resolved
  resolved=$(avahi-resolve -4 -n "$host" | awk '{print $2}')
  ip -4 -o addr show scope global | awk '{split($4,a,"/");print a[1]}' | grep -Fx "$resolved" >/dev/null || fail "$host does not resolve to a local address; check Avahi naming/conflicts."
  getent ahosts "$host" >/dev/null || fail 'System resolver cannot resolve the mDNS hostname; check libnss-mdns and /etc/nsswitch.conf.'
  [[ -z $(ss -H -ltn "sport = :$port") ]] || fail "TCP $port is already listening; stop the existing server or choose LAN_PORT."
  make build
  local password
  read_password
  if ! getent passwd tunnelbun >/dev/null; then
    sudo useradd --system --user-group --home-dir "$state_dir" --no-create-home --shell /usr/sbin/nologin tunnelbun
  fi
  [[ $(getent passwd tunnelbun | cut -d: -f6) == "$state_dir" && $(getent passwd tunnelbun | cut -d: -f7) == /usr/sbin/nologin ]] || fail 'Existing tunnelbun account is not the expected service account.'
  [[ $(id -u tunnelbun) -lt 1000 && $(id -gn tunnelbun) == tunnelbun ]] || fail 'Existing tunnelbun account is not a dedicated system account.'
  sudo install -d -m 0700 -o tunnelbun -g tunnelbun "$state_dir"
  sudo install -d -m 0750 -o root -g root /etc/tunnelbun
  local work
  work=$(mktemp -d); chmod 700 "$work"
  trap "rm -rf -- $(printf %q "$work")" EXIT
  printf %s "$password" > "$work/password"; chmod 600 "$work/password"; unset password
  sudo install -m 0600 -o tunnelbun -g tunnelbun "$work/password" "$state_dir/bootstrap-password"
  rm -f "$work/password"
  cat > "$work/control.env" <<ENV
LOCAL_MODE=true
LAN_HOST=$host
LAN_PORT=$port
MDNS_ADVERTISE=true
# Optional Web Push: set TUNNELBUN_PUSH_CONTACT to your operator email.
STATE_FILE=$state_dir/state.sqlite3
DATABASE_DRIVER=$driver
LOCAL_TLS_DIR=$state_dir/tls
BOOTSTRAP_USER=admin
BOOTSTRAP_PASSWORD_FILE=$state_dir/bootstrap-password
AGENT_DOWNLOAD_DIR=/usr/local/share/tunnelbun/agents
ENV
  if [[ $driver == postgres ]]; then
    sudo install -m 0600 -o tunnelbun -g tunnelbun -- "$dsn_source" "$state_dir/database-dsn"
    printf 'DATABASE_DSN_FILE=%s/database-dsn\n' "$state_dir" >> "$work/control.env"
  fi
  put 0600 "$work/control.env" "$control_env"
  controller_files
  # Install CLI only when no managed agent is enrolled/installed. Existing agents are upgraded explicitly.
  if ! loaded tunnelbunctl.service && ! sudo test -e "$agent_dir/node.json" && ! sudo test -e "$state_dir/node.json"; then
    put 0755 bin/tunnelbunctl "$installed_dir/tunnelbunctl"
  fi
  sudo systemctl daemon-reload
  sudo systemctl enable --now tunnelbun.service
  local ready=0
  for _ in {1..30}; do
    if sudo test -s "$state_dir/tls/ca.crt" && sudo curl --noproxy '*' --silent --fail --connect-timeout 1 --max-time 2 --cacert "$state_dir/tls/ca.crt" --resolve "$host:$port:127.0.0.1" "https://$host:$port/healthz" >/dev/null; then ready=1; break; fi
    sleep 1
  done
  ((ready)) || fail 'Controller did not pass verified HTTPS readiness. Run make status and sudo journalctl -u tunnelbun -n 50. State retained.'
  sudo rm -f "$state_dir/bootstrap-password"
  echo "Ready: https://$host:$port (admin)"
  publish_ca || echo "Warning: public CA export needs attention; see diagnostic above." >&2
  echo 'Trust the CA on your browser/phone; open the dashboard and follow Networks → Home → Guided setup.'
  rm -rf -- "$work"; trap - EXIT
  echo 'If UFW is active, allow HTTPS on your trusted LAN using the scoped rule in QUICKSTART.md.'
}
reset_installed() {
  check_host; loaded tunnelbun.service || fail 'No installed controller; use make reset-password for development.'
  standard_unit tunnelbun.service
  sudo test -f "$control_env" || fail 'Missing control.env.'
  local password tmp was_active=0
  read_password
  tmp=$(sudo mktemp "$state_dir/.reset-password.XXXXXX")
  trap "sudo rm -f -- $(printf %q "$tmp")" EXIT
  printf %s "$password" | sudo tee "$tmp" >/dev/null; unset password
  sudo chown tunnelbun:tunnelbun "$tmp"; sudo chmod 600 "$tmp"
  if active tunnelbun.service; then was_active=1; sudo systemctl stop tunnelbun.service; fi
  local result=0
  sudo systemd-run --wait --pipe --collect -p User=tunnelbun -p Group=tunnelbun -p "EnvironmentFile=$control_env" --setenv="RESET_PASSWORD_FILE=$tmp" "$installed_dir/tunnelbun" reset-password || result=$?
  sudo rm -f "$tmp"; trap - EXIT
  if ((was_active)); then sudo systemctl start tunnelbun.service; fi
  return "$result"
}
doctor_verbose() {
    versions
    echo '--- Host tools ---'
    for name in go avahi-resolve qrencode ip wg nft dnsmasq curl docker k3d kubectl; do
      printf '%s: ' "$name"; command -v "$name" || echo 'not found (some tools are optional)'
    done
    echo '--- Services ---'
    systemctl --no-pager status tunnelbun tunnelbunctl tunnelbun-dns tunnelbun-dns-refresh.timer tunnelbun-turn || true
    echo '--- Installed agent compatibility ---'
    if [[ -x "$installed_dir/tunnelbunctl" ]] && loaded tunnelbunctl.service; then sudo "$installed_dir/tunnelbunctl" doctor || echo "Agent diagnostic needs attention."; else echo "No enrolled agent service."; fi
}

service_summary() {
  local label=$1 unit=$2 optional=$3 load state enabled
  load=$(systemctl show "$unit" -p LoadState --value 2>/dev/null || true)
  state=$(systemctl show "$unit" -p ActiveState --value 2>/dev/null || true)
  enabled=$(systemctl is-enabled "$unit" 2>/dev/null || true)
  if [[ $load != loaded ]]; then
    state='Not installed'; if [[ $optional == yes ]]; then state='Not installed (optional)'; fi
  elif [[ $state == active ]]; then state="Running ($enabled)"
  elif [[ $state == failed ]]; then state="Needs repair (failed; $enabled)"
  elif [[ $enabled == enabled || $enabled == enabled-runtime ]]; then state='Needs repair (enabled, stopped)'
  else state="Not running ($enabled)"; fi
  printf '%-24s %s\n' "$label" "$state"
}
doctor_summary() {
  local name installed revision ca=/usr/local/share/tunnelbun/ca.crt
  echo 'Tunnelbun health — local host'
  revision=$(python3 deploy/build-id.py)
  for name in tunnelbun tunnelbunctl; do
    installed=$(version_of "$installed_dir/$name")
    printf '%-24s %s\n' "$name version" "$installed"
    if [[ -x "$installed_dir/$name" && $installed != *"($revision)" ]]; then echo '  Installed revision differs from source; run make upgrade.'; fi
  done
  service_summary Controller tunnelbun.service no
  service_summary 'WireGuard agent' tunnelbunctl.service no
  service_summary mDNS avahi-daemon.service no
  service_summary 'DNS resolver' tunnelbun-dns.service yes
  service_summary 'DNS refresh' tunnelbun-dns-refresh.timer yes
  service_summary 'RTC relay' tunnelbun-turn.service yes
  service_summary 'Cluster reporting' tunnelbun-cluster-report.timer yes
  if [[ -r $ca ]]; then
    if openssl verify -CApath /etc/ssl/certs "$ca" >/dev/null 2>&1; then echo 'System CA trust          Trusted by OpenSSL (browser trust may differ)'; else echo 'System CA trust          Not verified; run make trust-ca to opt in'; fi
  else echo 'System CA trust          No readable local CA export'; fi
  local missing=()
  for name in docker k3d kubectl; do command -v "$name" >/dev/null || missing+=("$name"); done
  if ((${#missing[@]})); then echo "Kubernetes tools         Optional; missing ${missing[*]}"; else echo 'Kubernetes tools         Found (runtime not checked)'; fi
  if command -v ip >/dev/null && ip -br addr show dev bun0 2>/dev/null; then :; else echo 'Default bun0            Not present (custom interfaces may differ)'; fi
  echo 'Service state is not end-to-end connectivity. Use Gateway capabilities to verify DNS, relay and peers.'
  echo 'Details: make doctor VERBOSE=1 (requests sudo for enrolled agent checks).'
}
dns_repair() {
  check_host
  loaded tunnelbunctl.service || fail 'Enrol a gateway first.'
  loaded tunnelbun-dns.service || fail 'Install gateway DNS units using Guided setup.'
  sudo "$installed_dir/tunnelbunctl" wait-tunnel
  sudo systemctl start tunnelbun-dns-refresh.service
  sudo systemctl enable --now tunnelbun-dns.service tunnelbun-dns-refresh.timer
  assert_active tunnelbun-dns.service
  echo 'DNS resolver running. Verify client resolution in Gateway capabilities.'
}
trust_ca() {
  check_host
  local ca=/usr/local/share/tunnelbun/ca.crt answer
  sudo cmp -s "$ca" "$state_dir/tls/ca.crt" || fail 'Public CA does not match installed controller authority. Repair export first.'
  openssl x509 -in "$ca" -noout -subject -fingerprint -sha256
  read -r -p 'Trust this local controller CA system-wide? [y/N] ' answer
  [[ $answer == y || $answer == Y ]] || { echo 'Trust store unchanged.'; return; }
  sudo install -o root -g root -m 0644 "$ca" /usr/local/share/ca-certificates/tunnelbun.crt
  sudo update-ca-certificates
  echo 'System trust updated. Browser and mobile trust may require separate installation.'
}
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
case "$mode" in
  versions) versions;;
  check-agent) check_agent;;
  install) install_host;;
  upgrade) upgrade;;
  reset-password) reset_installed;;
  doctor) if [[ ${2:-} == --verbose ]]; then doctor_verbose; else doctor_summary; fi;;
  dns-repair) dns_repair;;
  trust-ca) trust_ca;;
  *) fail 'Expected install, upgrade, doctor, versions, check-agent, dns-repair, trust-ca or reset-password';;
esac

fi
