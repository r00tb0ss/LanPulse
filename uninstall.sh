#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
# LanPulse uninstaller for Ubuntu / Debian. Removes what install.sh set up.
# Usage:  sudo ./uninstall.sh                 (asks before removing anything)
#         sudo /opt/lanpulse/uninstall.sh     (the installer keeps a copy here)
# Options:
#   --keep-data[=FILE]  save the data folder and settings to a tarball first
#                       (default /root/lanpulse-data-<date>.tar.gz)
#   --keep-backups      leave the dashboard's backups in /var/backups/lanpulse
#   --openvas           also remove the OpenVAS (Greenbone) containers, their data and images
#   --firewall          also remove the ufw rules the installer added (dashboard port and 514/udp)
#   --sensor            also remove a Cowrie honeypot sensor installed on this machine
#   --all               --openvas --firewall --sensor
#   --port N            dashboard port whose ufw rules to remove (default: the port in LanPulse's settings)
#   --yes, -y           don't ask; only removes the optional parts named on the command line
#   --dry-run           show what would be removed and change nothing
# System packages (nmap, Docker, Java, ...) are left installed: other software may use them.
#
# Everything is inside main() so bash reads the whole script before running any of it: this file may itself be
# /opt/lanpulse/uninstall.sh, which the uninstaller deletes.
main() {
set -uo pipefail

# Tests point this at a scratch folder; every path below lives under it. Leave it unset on a real machine.
R="${LANPULSE_UNINSTALL_TEST_ROOT:-}"
DEST=$R/opt/lanpulse
DATA=$DEST/data
SYSD=$R/etc/systemd/system
OPENVAS_PROJECT=greenbone-community-edition
SENSOR_DIR=$R/opt/lanpulse-sensor
RFC1918=(10.0.0.0/8 172.16.0.0/12 192.168.0.0/16)
# Path and timer units first, so nothing starts a helper while the services are being stopped.
UNITS=(lanpulse-update.path lanpulse-openvas.path lanpulse-yara.path lanpulse-ghidra.path lanpulse-ghidra-run.path
       lanpulse-yara-update.timer
       lanpulse.service lanpulse-update.service lanpulse-openvas.service lanpulse-yara.service
       lanpulse-yara-update.service lanpulse-ghidra.service lanpulse-ghidra-run.service)
HELPERS=(lanpulse-update.service lanpulse-openvas.service lanpulse-ghidra.service lanpulse-yara.service)
SENSOR_UNITS=(cowrie-clean.timer lanpulse-trap.service lanpulse-forwarder.service cowrie.service cowrie-clean.service)
FILES=("$R/etc/default/lanpulse" "$R/etc/cron.monthly/lanpulse-geoip" "$R/usr/local/lib/lanpulse-yara-manager.py")
for f in update update.new openvas openvas.new yara yara-update ghidra ghidra-run geoip vendors; do
  FILES+=("$R/usr/local/sbin/lanpulse-$f")
done
DIRS=("$DEST" "$R/etc/lanpulse")

YES="" DRY="" KEEP_DATA="" KEEP_FILE="" KEEP_BACKUPS="" DO_OPENVAS="" DO_FIREWALL="" DO_SENSOR="" PORT_ARG=""
usage() { sed -n '4,18p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    -y|--yes) YES=1 ;;
    --dry-run) DRY=1 ;;
    --keep-data) KEEP_DATA=1 ;;
    --keep-data=*) KEEP_DATA=1; KEEP_FILE="${1#*=}" ;;
    --keep-backups) KEEP_BACKUPS=1 ;;
    --openvas) DO_OPENVAS=yes ;;
    --firewall) DO_FIREWALL=yes ;;
    --sensor) DO_SENSOR=yes ;;
    --all) DO_OPENVAS=yes; DO_FIREWALL=yes; DO_SENSOR=yes ;;
    --port) PORT_ARG="${2:-}"; shift ;;
    --port=*) PORT_ARG="${1#*=}" ;;
    -h|--help) usage; return 0 ;;
    *) echo "Unknown option: $1 (see --help)" >&2; return 2 ;;
  esac
  shift
done
if [[ -n "$PORT_ARG" && ! "$PORT_ARG" =~ ^[0-9]+$ ]]; then echo "--port needs a number" >&2; return 2; fi

if [[ -z "$R" && $EUID -ne 0 ]]; then echo "Please run with sudo: sudo $0"; return 1; fi
SELF=$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "$0")
# How to run the uninstaller again later; the copy in /opt/lanpulse is about to be removed.
AGAIN=$SELF LATER=""
case "$SELF" in /opt/lanpulse/*) AGAIN=./uninstall.sh LATER=" (from a LanPulse download)" ;; esac
cd / || return 1

REMOVED=() KEPT=() FAILED=()
have() { command -v "$1" >/dev/null 2>&1; }
ask() {  # ask "question" default(y|n) -> 0 for yes
  local a d=$2
  [[ -n "$YES" ]] && { [[ $d == y ]]; return; }
  read -r -p "$1 " a </dev/tty || a=""
  a=${a:-$d}
  [[ "$a" =~ ^[Yy] ]]
}
rm_path() {  # rm_path <path> [label]
  local p=$1 label=${2:-${1#"$R"}}
  [[ -e "$p" || -L "$p" ]] || return 0
  if rm -rf -- "$p"; then REMOVED+=("$label"); else FAILED+=("couldn't remove $label"); fi
}
unit_known() { [[ -e "$SYSD/$1" || -L "$SYSD/$1" ]] || { have systemctl && systemctl cat "$1" >/dev/null 2>&1; }; }

# ---------------------------------------------------------------- what is here
FOUND_UNITS=()
for u in "${UNITS[@]}"; do unit_known "$u" && FOUND_UNITS+=("$u"); done
FOUND_FILES=()
for f in "${FILES[@]}" "$SYSD/lanpulse.service.d"; do [[ -e "$f" || -L "$f" ]] && FOUND_FILES+=("$f"); done
for d in "${DIRS[@]}"; do [[ -e "$d" ]] && FOUND_FILES+=("$d"); done
BACKUPS=$R/var/backups/lanpulse

# OpenVAS: Docker containers labelled with Greenbone's compose project. Found by label, so this also works when the
# compose file in the data folder is already gone.
OPENVAS_CONTAINERS=""
if have docker; then
  OPENVAS_CONTAINERS=$(docker ps -aq --filter "label=com.docker.compose.project=$OPENVAS_PROJECT" 2>/dev/null || true)
fi
[[ -z "$OPENVAS_CONTAINERS" ]] && DO_OPENVAS=""   # nothing to do

# Firewall: rules install.sh added for the dashboard port and syslog, from private ranges only.
PORTS=()
if [[ -n "$PORT_ARG" ]]; then PORTS=("$PORT_ARG")
else
  p=""
  if [[ -f "$DATA/settings.json" ]] && have python3; then
    p=$(python3 -I - "$DATA/settings.json" <<'PY' 2>/dev/null
import json, sys
try:
    print(int(json.load(open(sys.argv[1])).get("system", {}).get("port") or 8080))
except Exception:
    print(8080)
PY
)
  fi
  PORTS=("${p:-8080}")
fi
FW_RULES=()
if have ufw; then
  ufw_status=$(ufw status 2>/dev/null || true)
  for net in "${RFC1918[@]}"; do
    for pp in "${PORTS[@]}/tcp" "514/udp"; do
      grep -qE "^${pp//./\\.}[[:space:]]+ALLOW( IN)?[[:space:]]+${net//./\\.}([[:space:]]|$)" <<<"$ufw_status" \
        && FW_RULES+=("$pp $net")
    done
  done
fi
[[ ${#FW_RULES[@]} -eq 0 ]] && DO_FIREWALL=""

# Cowrie sensor on this machine: the container install (/opt/lanpulse-sensor) or the native Pi install, recognised by
# LanPulse's forwarder so a Cowrie that LanPulse didn't install is never touched.
SENSOR_DOCKER="" SENSOR_NATIVE=""
[[ -f "$SENSOR_DIR/docker-compose.yml" ]] && SENSOR_DOCKER=1
[[ -e "$SYSD/lanpulse-forwarder.service" || -d "$R/usr/local/lib/lanpulse-forwarder" ]] && SENSOR_NATIVE=1
[[ -z "$SENSOR_DOCKER$SENSOR_NATIVE" ]] && DO_SENSOR=""

if [[ ${#FOUND_UNITS[@]} -eq 0 && ${#FOUND_FILES[@]} -eq 0 && ! -d "$BACKUPS" && -z "$OPENVAS_CONTAINERS" \
      && ${#FW_RULES[@]} -eq 0 && -z "$SENSOR_DOCKER$SENSOR_NATIVE" ]]; then
  echo "LanPulse doesn't seem to be installed on this machine. Nothing to remove."
  return 0
fi

# ---------------------------------------------------------------- plan
echo "LanPulse uninstaller"
echo
echo "This removes:"
[[ ${#FOUND_UNITS[@]} -gt 0 ]] && echo "  - services: ${FOUND_UNITS[*]}"
for f in "${FOUND_FILES[@]}"; do
  case "$f" in
    "$DEST") echo "  - ${f#"$R"}  (the app, and its data: devices, history, settings, login, captured files)" ;;
    *) echo "  - ${f#"$R"}" ;;
  esac
done
if [[ -d "$BACKUPS" && -z "$KEEP_BACKUPS" ]]; then echo "  - ${BACKUPS#"$R"}  (backups made in Settings > Backup)"; fi
echo

if [[ -z "$YES" && -z "$DRY" ]]; then
  if ! { : </dev/tty; } 2>/dev/null; then echo "No terminal to ask on; run again with --yes. Nothing was changed." >&2; return 1; fi
  if [[ -d "$DATA" && -z "$KEEP_DATA" ]] && ask "Save a copy of your data and settings first? [Y/n]" y; then KEEP_DATA=1; fi
  if [[ -n "$OPENVAS_CONTAINERS" && -z "$DO_OPENVAS" ]]; then
    ask "OpenVAS (Greenbone) is installed in Docker. Remove its containers, data and images too? [y/N]" n && DO_OPENVAS=yes
  fi
  if [[ ${#FW_RULES[@]} -gt 0 && -z "$DO_FIREWALL" ]]; then
    ask "Remove the ufw rules LanPulse added (${FW_RULES[*]})? [Y/n]" y && DO_FIREWALL=yes
  fi
  if [[ -n "$SENSOR_DOCKER$SENSOR_NATIVE" && -z "$DO_SENSOR" ]]; then
    ask "A LanPulse Cowrie honeypot sensor is installed here. Remove it too? [y/N]" n && DO_SENSOR=yes
  fi
fi

if [[ -n "$KEEP_DATA" ]]; then
  [[ -z "$KEEP_FILE" ]] && KEEP_FILE=/root/lanpulse-data-$(date +%Y%m%d-%H%M%S).tar.gz
  [[ "$KEEP_FILE" == /* ]] || KEEP_FILE=$PWD/$KEEP_FILE
  case "$KEEP_FILE" in
    /opt/lanpulse|/opt/lanpulse/*|/etc/lanpulse/*|/var/backups/lanpulse/*)
      echo "The data copy can't go in $(dirname "$KEEP_FILE"): the uninstaller removes that folder." >&2; return 1 ;;
  esac
  echo "Your data will be saved to $KEEP_FILE first."
fi
[[ -n "$DO_OPENVAS" ]] && echo "Also removing OpenVAS: its Docker containers, volumes and images (Docker itself stays)."
[[ -n "$DO_FIREWALL" ]] && echo "Also removing ufw rules: ${FW_RULES[*]}"
[[ -n "$DO_SENSOR" ]] && echo "Also removing the Cowrie honeypot sensor on this machine, with its captures."
echo

if [[ -n "$DRY" ]]; then echo "Dry run: nothing was changed."; return 0; fi
if [[ -z "$YES" ]]; then
  read -r -p "Type yes to uninstall LanPulse: " a </dev/tty || a=""
  [[ "$a" == "yes" ]] || { echo "Cancelled. Nothing was changed."; return 1; }
fi

# A helper in the middle of an update or install would be cut off half way and could leave a broken system behind.
if have systemctl && [[ -z "$R" ]]; then
  for u in "${HELPERS[@]}"; do
    if systemctl is-active --quiet "$u" 2>/dev/null; then
      echo "$u is running right now (an update or install started from the dashboard)." >&2
      echo "Wait for it to finish, then run the uninstaller again. Nothing was changed." >&2
      return 1
    fi
  done
fi

# ---------------------------------------------------------------- data copy (before anything is removed)
if [[ -n "$KEEP_DATA" ]]; then
  KEEP_FILE=$R$KEEP_FILE
  parts=()
  for p in opt/lanpulse/data etc/lanpulse etc/default/lanpulse; do [[ -e "$R/$p" ]] && parts+=("$p"); done
  if [[ ${#parts[@]} -eq 0 ]]; then
    echo "No data folder or settings found, so there was nothing to save."
    KEEP_FILE=""
  else
    echo "==> Saving your data to ${KEEP_FILE#"$R"}"
    mkdir -p "$(dirname "$KEEP_FILE")"
    # Leave out the updater's rollback copy of the old app and any half-uploaded update: they're large and not data.
    if ( umask 077; tar -czf "$KEEP_FILE" -C "${R:-/}" --warning=no-file-ignored \
           --exclude=opt/lanpulse/data/update/previous.tgz --exclude='opt/lanpulse/data/update/incoming.zip*' \
           "${parts[@]}" ) && tar -tzf "$KEEP_FILE" >/dev/null; then
      chmod 600 "$KEEP_FILE"
      KEPT+=("your data and settings, saved to ${KEEP_FILE#"$R"}")
    else
      echo "Couldn't save the data copy, so nothing was removed. Free some disk space or pick another place with --keep-data=FILE." >&2
      rm -f "$KEEP_FILE"
      return 1
    fi
  fi
fi

# ---------------------------------------------------------------- services
if [[ ${#FOUND_UNITS[@]} -gt 0 ]]; then
  echo "==> Stopping and removing LanPulse services"
  if have systemctl; then
    for u in "${FOUND_UNITS[@]}"; do
      systemctl disable --now "$u" >/dev/null 2>&1 || systemctl stop "$u" >/dev/null 2>&1 || true
    done
  fi
  n=${#REMOVED[@]}
  for u in "${FOUND_UNITS[@]}"; do rm_path "$SYSD/$u"; done
  n=$(( ${#REMOVED[@]} - n ))
  (( n > 0 )) && REMOVED=("${REMOVED[@]:0:${#REMOVED[@]}-n}" "$n systemd units (lanpulse*.service, .path, .timer)")
fi
rm_path "$SYSD/lanpulse.service.d"
# links left by a unit file that was deleted by hand before it was disabled
for l in "$SYSD"/*.wants/lanpulse*; do [[ -L "$l" && ! -e "$l" ]] && rm -f -- "$l"; done

# ---------------------------------------------------------------- OpenVAS (before the data folder holding its socket)
if [[ -n "$DO_OPENVAS" ]]; then
  echo "==> Removing OpenVAS containers, volumes and images (this can take a minute)"
  lbl="label=com.docker.compose.project=$OPENVAS_PROJECT"
  images=$(docker ps -a --filter "$lbl" --format '{{.Image}}' 2>/dev/null | sort -u)
  if docker rm -f $OPENVAS_CONTAINERS >/dev/null 2>&1; then REMOVED+=("OpenVAS containers"); else FAILED+=("couldn't remove some OpenVAS containers"); fi
  vols=$(docker volume ls -q --filter "$lbl" 2>/dev/null || true)
  if [[ -n "$vols" ]]; then
    if docker volume rm $vols >/dev/null 2>&1; then REMOVED+=("OpenVAS data volumes"); else FAILED+=("couldn't remove some OpenVAS volumes"); fi
  fi
  nets=$(docker network ls -q --filter "$lbl" 2>/dev/null || true)
  [[ -n "$nets" ]] && docker network rm $nets >/dev/null 2>&1
  if [[ -n "$images" ]]; then
    # shellcheck disable=SC2086
    if docker rmi $images >/dev/null 2>&1; then REMOVED+=("OpenVAS images"); else KEPT+=("some OpenVAS images (still used by another container); see: docker images"); fi
  fi
elif [[ -n "$OPENVAS_CONTAINERS" ]]; then
  KEPT+=("OpenVAS containers in Docker; remove them later with: sudo $AGAIN --openvas$LATER")
fi

# ---------------------------------------------------------------- files and folders
echo "==> Removing LanPulse files"
for f in "${FILES[@]}"; do rm_path "$f"; done
for d in "${DIRS[@]}"; do rm_path "$d"; done
if [[ -d "$BACKUPS" ]]; then
  if [[ -n "$KEEP_BACKUPS" ]]; then KEPT+=("dashboard backups in ${BACKUPS#"$R"}"); else rm_path "$BACKUPS"; fi
fi

# ---------------------------------------------------------------- firewall
if [[ -n "$DO_FIREWALL" ]]; then
  echo "==> Removing LanPulse's ufw rules"
  for r in "${FW_RULES[@]}"; do
    pp=${r%% *} net=${r#* }
    if ufw delete allow from "$net" to any port "${pp%/*}" proto "${pp#*/}" >/dev/null 2>&1; then
      REMOVED+=("ufw rule: allow $pp from $net")
    else
      FAILED+=("couldn't remove ufw rule: allow $pp from $net")
    fi
  done
elif [[ ${#FW_RULES[@]} -gt 0 ]]; then
  KEPT+=("ufw rules ${FW_RULES[*]}; remove them later with: sudo $AGAIN --firewall$LATER")
fi

# ---------------------------------------------------------------- honeypot sensor
if [[ -n "$DO_SENSOR" ]]; then
  echo "==> Removing the Cowrie honeypot sensor"
  if [[ -n "$SENSOR_DOCKER" ]]; then
    ok=""
    if have docker && docker compose version >/dev/null 2>&1; then
      (cd "$SENSOR_DIR" && docker compose down -v >/dev/null 2>&1) && ok=1
    elif have podman-compose; then
      (cd "$SENSOR_DIR" && podman-compose down -v >/dev/null 2>&1) && ok=1
    elif have docker-compose; then
      (cd "$SENSOR_DIR" && docker-compose down -v >/dev/null 2>&1) && ok=1
    fi
    if [[ -n "$ok" ]]; then REMOVED+=("sensor containers and volumes"); else FAILED+=("couldn't stop the sensor containers (docker compose down -v in ${SENSOR_DIR#"$R"})"); fi
    rm_path "$SENSOR_DIR"
  fi
  if [[ -n "$SENSOR_NATIVE" ]]; then
    for u in "${SENSOR_UNITS[@]}"; do
      if unit_known "$u"; then
        have systemctl && { systemctl disable --now "$u" >/dev/null 2>&1 || true; }
        rm_path "$SYSD/$u"
      fi
    done
    for f in /etc/lanpulse-forwarder.env /etc/lanpulse-trap.env /etc/lanpulse-cleanup.conf /etc/cron.daily/cowrie-clean \
             /usr/local/lib/lanpulse-forwarder /var/lib/lanpulse-forwarder; do
      rm_path "$R$f"
    done
    if [[ -z "$R" ]] && id cowrie >/dev/null 2>&1; then
      if userdel -r cowrie >/dev/null 2>&1 || ! id cowrie >/dev/null 2>&1; then
        REMOVED+=("user 'cowrie' and /home/cowrie (Cowrie and its captures)")
      else
        FAILED+=("couldn't remove the 'cowrie' user")
      fi
    elif [[ -n "$R" && -d "$R/home/cowrie" ]]; then
      rm_path "$R/home/cowrie"
    fi
  fi
elif [[ -n "$SENSOR_DOCKER$SENSOR_NATIVE" ]]; then
  KEPT+=("the Cowrie honeypot sensor on this machine; remove it later with: sudo $AGAIN --sensor$LATER")
fi

have systemctl && { systemctl daemon-reload >/dev/null 2>&1; systemctl reset-failed >/dev/null 2>&1; } || true

# ---------------------------------------------------------------- summary
echo
if [[ ${#FAILED[@]} -eq 0 ]]; then echo "LanPulse was uninstalled."; else echo "LanPulse was uninstalled, with problems:"; fi
for x in "${FAILED[@]}"; do echo "  ! $x"; done
if [[ ${#REMOVED[@]} -gt 0 ]]; then echo "Removed:"; for x in "${REMOVED[@]}"; do echo "  - $x"; done; fi
if [[ ${#KEPT[@]} -gt 0 ]]; then echo "Kept:"; for x in "${KEPT[@]}"; do echo "  - $x"; done; fi
echo "Left installed: system packages such as nmap, avahi-utils, Docker and Java, which other software may use."
echo "  Remove any you don't need with: sudo apt remove <package>"
if [[ -n "${KEEP_FILE:-}" ]]; then
  echo
  echo "To reinstall later with your data: sudo tar -xzf ${KEEP_FILE#"$R"} -C /   then run install.sh as usual."
fi
[[ ${#FAILED[@]} -eq 0 ]]
}
main "$@"; exit
