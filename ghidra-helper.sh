#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
# LanPulse Ghidra setup helper: installs or removes Ghidra for the optional deep analysis of captured programs.
# Invoked only by the root-owned systemd path unit lanpulse-ghidra.path, when the dashboard writes data/ghidra/request.
set -euo pipefail
D=${LANPULSE_GHIDRA_DIR:-/opt/lanpulse/data/ghidra}
INSTALL=/opt/lanpulse/ghidra
JDK_DIR=/opt/lanpulse/jdk
# Pinned release. The download is checked against this SHA-256 (published in the release notes) before it is unpacked.
GHIDRA_TAG=Ghidra_12.1.4_build
GHIDRA_VERSION=12.1.4
GHIDRA_SHA256=ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db
MIN_RAM_MB=3400
LOG=$D/log.txt
STATUS=$D/status.json
# This runs as root, but the folder is writable by the dashboard. Never follow a link planted there.
[[ -L "$D" ]] && { echo "refusing a symlinked $D" >&2; exit 1; }
mkdir -p "$D"
chmod 700 "$D"
state() { rm -f "$STATUS.tmp"; ( set -C; printf '{"state":"%s","message":"%s","t":%s}\n' "$1" "$2" "$(date +%s)" > "$STATUS.tmp" ); chmod 600 "$STATUS.tmp"; mv -f "$STATUS.tmp" "$STATUS"; }
fail() { [[ -L "$LOG" ]] || echo "!! $1" >> "$LOG"; state failed "$1"; exit 1; }
[[ -f "$D/request" && ! -L "$D/request" ]] || exit 0
ACTION=$(python3 -I - "$D/request" <<'PY'
import json,sys
try:
 d=json.load(open(sys.argv[1])); print(d.get('action','') if isinstance(d,dict) else '')
except Exception: print('')
PY
)
rm -f "$D/request"
rm -f "$LOG"; ( set -C; : > "$LOG" ); chmod 600 "$LOG"
exec >> "$LOG" 2>&1
echo "== LanPulse Ghidra $ACTION $(date) =="

java_ok() {    # a JDK (not only a JRE: Ghidra compiles its Java scripts) of version 21 or newer
  local home=$1
  [[ -x "$home/bin/javac" ]] || return 1
  local v; v=$("$home/bin/javac" -version 2>&1 | awk '{print $2}' | cut -d. -f1)
  [[ "$v" =~ ^[0-9]+$ && "$v" -ge 21 ]]
}

find_java() {
  local c
  for c in "$JDK_DIR" /usr/lib/jvm/java-21-openjdk-* /usr/lib/jvm/java-25-openjdk-* /usr/lib/jvm/*; do
    [[ -d "$c" ]] && java_ok "$c" && { echo "$c"; return 0; }
  done
  return 1
}

install_java() {
  local pkg
  for pkg in openjdk-21-jdk-headless openjdk-25-jdk-headless; do
    if apt-cache show "$pkg" >/dev/null 2>&1; then
      echo "Installing $pkg"
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$pkg" && return 0
    fi
  done
  # Older systems (Debian 12, Raspberry Pi OS Bookworm) ship only Java 17: use the Eclipse Temurin 21 JDK instead.
  local arch
  case "$(uname -m)" in
    x86_64) arch=x64 ;;
    aarch64|arm64) arch=aarch64 ;;
    *) fail "No Java 21 package for this processor ($(uname -m)). Ghidra needs a 64-bit x86 or ARM machine." ;;
  esac
  echo "Downloading Eclipse Temurin 21 JDK ($arch)"
  local meta link sum tmp
  meta=$(curl -fsSL --max-time 60 "https://api.adoptium.net/v3/assets/latest/21/hotspot?architecture=$arch&image_type=jdk&os=linux&vendor=eclipse") \
    || fail "Could not reach api.adoptium.net to download Java 21."
  read -r link sum < <(python3 -I -c '
import json,sys
d=json.load(sys.stdin)[0]["binary"]["package"]
print(d["link"], d["checksum"])' <<<"$meta") || fail "Unexpected answer from api.adoptium.net."
  [[ "$link" == https://github.com/adoptium/* && "$sum" =~ ^[0-9a-f]{64}$ ]] || fail "Unexpected Java download link."
  tmp=$(mktemp -d)
  curl -fsSL --max-time 900 -o "$tmp/jdk.tgz" "$link" || { rm -rf "$tmp"; fail "Java download failed."; }
  echo "$sum  $tmp/jdk.tgz" | sha256sum -c - || { rm -rf "$tmp"; fail "Java download did not match its checksum."; }
  rm -rf "$JDK_DIR.new"; mkdir -p "$JDK_DIR.new"
  tar -xzf "$tmp/jdk.tgz" -C "$JDK_DIR.new" --strip-components=1 --no-same-owner
  rm -rf "$tmp" "$JDK_DIR"; mv "$JDK_DIR.new" "$JDK_DIR"
  chmod -R go+rX "$JDK_DIR"
}

case "$ACTION" in
  install)
    state installing "Installing Ghidra $GHIDRA_VERSION… this downloads about 450 MB."
    ram=$(awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo)
    [[ "$ram" -ge "$MIN_RAM_MB" ]] || fail "This machine has ${ram} MB of memory; Ghidra needs about 4 GB."
    free=$(df -Pm /opt | awk 'NR==2{print $4}')
    [[ "$free" -ge 2500 ]] || fail "Ghidra needs about 2.5 GB of free disk space in /opt; only ${free} MB is free."
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unzip curl >/dev/null || true
    JAVA=$(find_java || true)
    if [[ -z "$JAVA" ]]; then
      install_java
      JAVA=$(find_java) || fail "Java 21 was installed but could not be found."
    fi
    echo "Using Java at $JAVA"
    # Find the release zip through the GitHub API; the pinned checksum is what decides whether it is trusted.
    url=$(curl -fsSL --max-time 60 -H "Accept: application/vnd.github+json" \
          "https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/tags/$GHIDRA_TAG" | python3 -I -c '
import json,re,sys
for a in json.load(sys.stdin).get("assets", []):
    if re.fullmatch(r"ghidra_[0-9.]+_PUBLIC_[0-9]{8}\.zip", a.get("name","")):
        print(a["browser_download_url"]); break') || fail "Could not reach GitHub to find the Ghidra download."
    [[ "$url" == https://github.com/NationalSecurityAgency/ghidra/releases/download/* ]] || fail "Ghidra download not found on GitHub."
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    echo "Downloading $url"
    curl -fsSL --max-time 1800 -o "$tmp/ghidra.zip" "$url" || fail "Ghidra download failed."
    echo "$GHIDRA_SHA256  $tmp/ghidra.zip" | sha256sum -c - || fail "The Ghidra download did not match the pinned checksum. Nothing was installed."
    unzip -q "$tmp/ghidra.zip" -d "$tmp/x" || fail "Could not unpack Ghidra."
    top=$(find "$tmp/x" -mindepth 1 -maxdepth 1 -type d -name 'ghidra_*' | head -1)
    [[ -x "$top/support/analyzeHeadless" ]] || fail "The Ghidra download doesn't contain the headless analyzer."
    # Release zips carry the decompiler for 64-bit x86 Linux; on ARM (Raspberry Pi 5) it is built here once.
    if [[ "$(uname -m)" =~ ^(aarch64|arm64)$ && ! -x "$top/Ghidra/Features/Decompiler/os/linux_arm_64/decompile" ]]; then
      state installing "Building Ghidra's decompiler for ARM… this can take 15 minutes."
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq build-essential >/dev/null || fail "Could not install a C++ compiler."
      JAVA_HOME="$JAVA" PATH="$JAVA/bin:$PATH" "$top/support/buildNatives" || fail "Building Ghidra's decompiler for ARM failed. See the log."
    fi
    rm -rf "$INSTALL.new"; mkdir -p "$INSTALL.new"
    mv "$top" "$INSTALL.new/app"
    python3 -I -c 'import json,sys,time; json.dump({"version":sys.argv[1],"tag":sys.argv[2],"sha256":sys.argv[3],"java":sys.argv[4],"installed_at":time.time()}, open(sys.argv[5],"w"))' \
      "$GHIDRA_VERSION" "$GHIDRA_TAG" "$GHIDRA_SHA256" "$JAVA" "$INSTALL.new/lanpulse-installed.json"
    chown -R root:root "$INSTALL.new"; chmod -R go+rX,go-w "$INSTALL.new"
    rm -rf "$INSTALL"; mv "$INSTALL.new" "$INSTALL"
    state done "Ghidra $GHIDRA_VERSION is installed. Open a captured program and choose Analyze with Ghidra."
    ;;
  remove)
    state installing "Removing Ghidra…"
    rm -rf "$INSTALL" "$INSTALL.new" "$JDK_DIR" "$JDK_DIR.new"
    state done "Ghidra was removed. Saved reports are kept."
    ;;
  *) fail "Unknown Ghidra setup request." ;;
esac
