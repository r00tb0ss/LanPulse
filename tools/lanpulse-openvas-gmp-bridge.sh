#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Configure a loopback-only TCP bridge from SSH forwarding to Greenbone's Unix GMP socket.
set -euo pipefail

UNIT=/etc/systemd/system/lanpulse-openvas-gmp-bridge.service
STATE=/etc/lanpulse-openvas-gmp-bridge.conf
ACTION=${1:-}
SOCKET=${2:-}
PORT=${3:-9390}

usage() {
  echo "Usage: sudo $0 install /path/to/gvmd.sock [port]"
  echo "       sudo $0 remove"
  exit 2
}
[[ $EUID -eq 0 ]] || { echo "Run with sudo/root." >&2; exit 1; }

case "$ACTION" in
  install)
    [[ $# -ge 2 && $# -le 3 ]] || usage
    [[ "$PORT" =~ ^[0-9]+$ ]] && (( PORT >= 1 && PORT <= 65535 )) || usage
    [[ "$SOCKET" =~ ^/[A-Za-z0-9_./-]+$ ]] || { echo "Socket path must be an absolute path using only letters, numbers, slash, dot, underscore or dash." >&2; exit 1; }
    [[ -S "$SOCKET" ]] || { echo "Greenbone GMP socket not found: $SOCKET" >&2; exit 1; }
    command -v socat >/dev/null 2>&1 || {
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq
      apt-get install -y socat
    }
    install -d -m 0755 /etc/lanpulse-openvas
    printf 'SOCKET=%q\nPORT=%q\n' "$SOCKET" "$PORT" > "$STATE"
    chmod 0600 "$STATE"
    cat > "$UNIT" <<'EOF'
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
EOF
    systemctl daemon-reload
    systemctl enable --now lanpulse-openvas-gmp-bridge.service
    echo "GMP bridge listening on 127.0.0.1:$PORT; SSH forwarding only. No LAN/public listener created."
    ;;
  remove)
    [[ $# -eq 1 ]] || usage
    systemctl disable --now lanpulse-openvas-gmp-bridge.service 2>/dev/null || true
    rm -f "$UNIT" "$STATE"
    systemctl daemon-reload
    echo "LanPulse GMP bridge removed. Greenbone itself was not changed."
    ;;
  *) usage ;;
esac
