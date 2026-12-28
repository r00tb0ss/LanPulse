#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Provision Greenbone Community Edition on a dedicated remote scanner host.
# Invoked only over verified SSH by LanPulse; requires root privileges.
set -euo pipefail

ACTION=${1:-install}
PORT=${2:-9390}
BASE=/opt/lanpulse-openvas
DATA=$BASE/data
COMPOSE=$BASE/compose.yaml
SOCKET_DIR=$DATA/gvmd
SOCKET=$SOCKET_DIR/gvmd.sock
STATE_DIR=/var/lib/lanpulse-openvas
LOG=$STATE_DIR/install.log
BRIDGE_UNIT=/etc/systemd/system/lanpulse-openvas-gmp-bridge.service
BRIDGE_ENV=/etc/lanpulse-openvas-gmp-bridge.conf
PROJECT=greenbone-community-edition
URL=https://greenbone.github.io/docs/latest/_static/compose.yaml

[[ $EUID -eq 0 ]] || { echo "Run as root." >&2; exit 1; }
[[ "$PORT" =~ ^[0-9]+$ ]] && (( PORT >= 1 && PORT <= 65535 )) || { echo "Invalid GMP port." >&2; exit 2; }
mkdir -p "$STATE_DIR"
chmod 700 "$STATE_DIR"
touch "$LOG"
chmod 600 "$LOG"
exec 3>&1
exec >>"$LOG" 2>&1

state() {
  local status=$1 message=$2
  python3 - "$STATE_DIR/status.json" "$status" "$message" <<'PY'
import json, os, sys, tempfile, time
path, state, message = sys.argv[1:]
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".status-")
with os.fdopen(fd, "w") as f:
    json.dump({"state": state, "message": message, "updated": int(time.time())}, f)
    f.write("\n")
os.chmod(tmp, 0o600)
os.replace(tmp, path)
PY
}
fail() { state failed "$1"; echo "ERROR: $1"; exit 1; }
dc() { docker compose -f "$COMPOSE" -p "$PROJECT" "$@"; }

case "$ACTION" in
  status)
    if [[ -f "$STATE_DIR/status.json" ]]; then cat "$STATE_DIR/status.json" >&3; else echo '{"state":"not-installed","message":"Remote scanner is not installed."}' >&3; fi
    exit 0
    ;;
  remove)
    state removing "Removing Greenbone and the LanPulse GMP bridge…"
    [[ -f "$COMPOSE" ]] && dc down -v || true
    systemctl disable --now lanpulse-openvas-gmp-bridge.service 2>/dev/null || true
    rm -f "$BRIDGE_UNIT" "$BRIDGE_ENV"
    systemctl daemon-reload
    rm -rf "$BASE" "$STATE_DIR"
    echo "Remote Greenbone and its data have been removed."
    exit 0
    ;;
  update)
    # The feed comes as data containers: pull and start only those; the scanner and gvmd load the new feed by themselves.
    [[ -f "$COMPOSE" ]] || fail "Greenbone isn't installed on this host, so there is no feed to update."
    KEPT="Greenbone keeps using the feed it already has."
    state updating "Downloading the latest vulnerability feed…"
    svcs=$(dc config --services | grep -xE 'notus-data|vulnerability-tests|scap-data|dfn-cert-data|cert-bund-data|report-formats|data-objects') \
      || fail "The Greenbone compose file has no feed containers. $KEPT"
    ok=""
    for i in 1 2 3; do
      # shellcheck disable=SC2086
      if dc pull $svcs; then ok=1; break; fi
      sleep 60
    done
    [[ -n "$ok" ]] || fail "Downloading the feed kept failing; check DNS and internet access. $KEPT"
    ok=""
    for i in 1 2 3 4 5; do
      state updating "Handing the new feed to Greenbone (attempt $i of 5)…"
      # shellcheck disable=SC2086
      if dc up -d $svcs; then ok=1; break; fi
      sleep 60
    done
    [[ -n "$ok" ]] || fail "The new feed was downloaded, but its containers didn't start properly. Try the update again."
    state done "The latest feed is downloaded. Greenbone loads it in the background, which can take from a few minutes to a few hours."
    exit 0
    ;;
  install) ;;
  *) echo "Usage: $0 install|update|remove|status [gmp-port]" >&2; exit 2 ;;
esac

state installing "Checking remote host requirements…"
mem_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
(( mem_mb >= 3500 )) || fail "Greenbone needs about 4 GB RAM; this host has ${mem_mb} MB."
free_gb=$(df -BG --output=avail /var/lib 2>/dev/null | tail -1 | tr -dc 0-9)
(( ${free_gb:-0} >= 15 )) || fail "Greenbone needs about 15 GB free disk space; this host has ${free_gb:-0} GB."

if ! docker compose version >/dev/null 2>&1; then
  state installing "Installing Docker and Compose…"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq || fail "apt-get update failed."
  apt-get install -y -qq docker.io docker-compose-v2 || apt-get install -y -qq docker.io docker-compose-plugin \
    || fail "Docker Compose could not be installed from this host's package sources."
  systemctl enable --now docker || fail "Docker did not start."
fi
docker compose version >/dev/null 2>&1 || fail "Docker Compose is unavailable."

state installing "Preparing Greenbone Community Edition…"
mkdir -p "$SOCKET_DIR"
chmod 755 "$SOCKET_DIR"
curl -fsSL --max-time 60 "$URL" -o "$COMPOSE.new" || fail "Could not download the official Greenbone compose file."
grep -q 'gvmd_socket_vol:/run/gvmd' "$COMPOSE.new" || fail "Greenbone's compose layout changed; refusing an unsafe automatic setup."
sed -i "s#gvmd_socket_vol:/run/gvmd#$SOCKET_DIR:/run/gvmd#g" "$COMPOSE.new"
mv -f "$COMPOSE.new" "$COMPOSE"
chmod 600 "$COMPOSE"

state installing "Downloading Greenbone containers (several GB)…"
pulled=""
for i in 1 2 3 4 5 6; do
  state installing "Downloading Greenbone containers (attempt $i of 6)…"
  if dc pull; then pulled=1; break; fi
  sleep 60
done
[[ -n "$pulled" ]] || fail "Greenbone container downloads failed after six attempts; check DNS, internet access and registry.community.greenbone.net."

state installing "Starting Greenbone and synchronizing its feeds…"
started=""
for i in $(seq 1 30); do
  state installing "Starting Greenbone and syncing feed data (attempt $i of 30)…"
  if dc up -d; then started=1; break; fi
  sleep 120
done
[[ -n "$started" ]] || fail "Greenbone containers did not become healthy. Check internet access and the Greenbone data-container logs."

state installing "Waiting for the Greenbone admin account…"
PW=$(python3 -c 'import secrets,string; print("".join(secrets.choice(string.ascii_letters+string.digits) for _ in range(32)))')
ok=""
for i in $(seq 1 60); do
  if dc exec -T -u gvmd gvmd gvmd --user=admin --new-password="$PW" >/dev/null 2>&1; then ok=1; break; fi
  sleep 10
done
[[ -n "$ok" ]] || fail "Greenbone started, but its admin account could not be initialized."
printf '%s' "$PW" > "$STATE_DIR/admin.pw"
chmod 600 "$STATE_DIR/admin.pw"

state installing "Configuring the SSH-only GMP bridge…"
command -v socat >/dev/null 2>&1 || {
  apt-get update -qq && apt-get install -y -qq socat || fail "Could not install socat for the loopback GMP bridge."
}
printf 'SOCKET=%q\nPORT=%q\n' "$SOCKET" "$PORT" > "$BRIDGE_ENV"
chmod 600 "$BRIDGE_ENV"
cat > "$BRIDGE_UNIT" <<'UNIT'
[Unit]
Description=LanPulse loopback-only Greenbone GMP bridge
After=network.target docker.service
Wants=docker.service

[Service]
Type=simple
EnvironmentFile=/etc/lanpulse-openvas-gmp-bridge.conf
ExecStart=/usr/bin/socat TCP-LISTEN:${PORT},bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:${SOCKET}
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now lanpulse-openvas-gmp-bridge.service || fail "The GMP bridge service could not start."
state done "Greenbone is installed. The GMP service listens on remote loopback only and is reachable through SSH forwarding. Feed synchronization may continue for 30–90 minutes."
echo "Remote Greenbone installation completed; GMP bridge bound to 127.0.0.1:$PORT."
