#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
# LanPulse Ghidra runner: analyzes one captured program with Ghidra's headless analyzer and writes a JSON report.
# Invoked only by lanpulse-ghidra-run.service, which runs it with no network, no root powers, a read-only system,
# a memory cap and a time limit (see install.sh). Ghidra reads the file; nothing in it is executed.
set -euo pipefail
J=${LANPULSE_GHIDRA_JOB:-/opt/lanpulse/data/ghidra/job}
INSTALL=/opt/lanpulse/ghidra
SCRIPTS=/opt/lanpulse/tools/ghidra
STATUS=$J/status.json
[[ -L "$J" ]] && { echo "refusing a symlinked $J" >&2; exit 1; }
[[ -f "$J/request" && ! -L "$J/request" ]] || exit 0
SHA=$(python3 -I - "$J/request" <<'PY'
import json,re,sys
try:
    d=json.load(open(sys.argv[1])); s=str(d.get('sha256','')) if isinstance(d,dict) else ''
    print(s if re.fullmatch(r'[0-9a-f]{64}', s) else '')
except Exception: print('')
PY
)
rm -f "$J/request"
state() { python3 -I -c 'import json,sys,time; json.dump({"state":sys.argv[1],"message":sys.argv[2],"sha256":sys.argv[3],"t":time.time()}, open(sys.argv[4],"w"))' \
            "$1" "$2" "$SHA" "$STATUS.tmp"; mv -f "$STATUS.tmp" "$STATUS"; }
W=$(mktemp -d)                         # private /tmp of this service
trap 'rm -rf "$W"' EXIT
finish_log() { tail -c 20000 "$W/run.log" > "$J/log.txt.tmp" 2>/dev/null || true; mv -f "$J/log.txt.tmp" "$J/log.txt" 2>/dev/null || true; }
fail() { echo "!! $1" >> "$W/run.log"; finish_log; state failed "$1"; exit 1; }
: > "$W/run.log"
[[ -n "$SHA" ]] || fail "Bad analysis request."
[[ -f "$INSTALL/lanpulse-installed.json" && -x "$INSTALL/app/support/analyzeHeadless" ]] || fail "Ghidra is not installed."
state running "Ghidra is analyzing the file…"
# Copy the file without following links, and check it is the file that was asked for.
python3 -I - "$J/sample.bin" "$W/$SHA" "$SHA" <<'PY' || fail "The file to analyze is missing or does not match its hash."
import hashlib,os,stat,sys
fd=os.open(sys.argv[1], os.O_RDONLY|os.O_NOFOLLOW)
st=os.fstat(fd)
if not stat.S_ISREG(st.st_mode) or st.st_size > 20*1024*1024: sys.exit(1)
data=b""
with os.fdopen(fd,"rb") as f: data=f.read(20*1024*1024+1)
if hashlib.sha256(data).hexdigest()!=sys.argv[3]: sys.exit(1)
open(sys.argv[2],"wb").write(data)
PY
# Packed with UPX: unpack first, or Ghidra sees only the small unpacking stub. Bots often damage the UPX header so
# that "upx -d" refuses them; then the packed file is analyzed as it is and the report says so.
UNPACKED=none
if python3 -I -c 'import sys; d=open(sys.argv[1],"rb").read(); sys.exit(0 if b"UPX!" in d[:4096] or b"UPX!" in d[-4096:] else 1)' "$W/$SHA"; then
  UNPACKED=upx-failed
  if command -v upx >/dev/null 2>&1; then
    if timeout 120 upx -q -d -o "$W/unpacked" "$W/$SHA" >> "$W/run.log" 2>&1 && [[ -s "$W/unpacked" ]]; then
      mv -f "$W/unpacked" "$W/$SHA"; UNPACKED=upx
    else
      echo "upx could not unpack this file; analyzing it packed." >> "$W/run.log"
    fi
  else
    echo "This file is packed with UPX but upx is not installed; analyzing it packed." >> "$W/run.log"
  fi
fi
# Go programs keep every function's name in their pclntab even when stripped: read them for the report script.
timeout 120 python3 -I "$SCRIPTS/gonames.py" "$W/$SHA" > "$W/gonames.txt" 2>> "$W/run.log" \
  || echo "# note: the Go name reader stopped with an error (see the log)" > "$W/gonames.txt"
echo "Go function names recovered: $(grep -vc '^#' "$W/gonames.txt" || true)" >> "$W/run.log"
grep '^# note:' "$W/gonames.txt" >> "$W/run.log" || true
JAVA=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("java",""))' "$INSTALL/lanpulse-installed.json")
# Java takes the home folder from the user database (/root), not from $HOME, and /root is hidden and read-only here.
# Point Ghidra's settings, cache and Java's user.home at this run's private folder instead.
export JAVA_HOME=$JAVA PATH="$JAVA/bin:$PATH" HOME="$W/home" XDG_CONFIG_HOME="$W/home/.config" XDG_CACHE_HOME="$W/home/.cache"
export JAVA_TOOL_OPTIONS="-Duser.home=$W/home -Djava.io.tmpdir=$W/tmp"
mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME" "$W/tmp" "$W/proj"
set +e
timeout --kill-after=30 20m "$INSTALL/app/support/analyzeHeadless" "$W/proj" lanpulse \
  -import "$W/$SHA" -scriptPath "$SCRIPTS" -postScript LanPulseReport.java "$W/report.json" "$W/gonames.txt" "$UNPACKED" "$W/index.json" \
  -deleteProject -analysisTimeoutPerFile 900 -max-cpu 2 >> "$W/run.log" 2>&1
rc=$?
set -e
[[ $rc -eq 124 || $rc -eq 137 ]] && fail "Ghidra ran out of time (20 minutes)."
[[ -s "$W/report.json" ]] || fail "Ghidra could not analyze this file (exit code $rc). See the log."
# The index and (for an unpacked file) the bytes Ghidra read are what the AI investigator browses later.
rm -f "$J/index.json" "$J/analyzed.bin"
[[ -s "$W/index.json" ]] && cp "$W/index.json" "$J/index.json.tmp" && mv -f "$J/index.json.tmp" "$J/index.json"
[[ $UNPACKED == upx ]] && cp "$W/$SHA" "$J/analyzed.bin.tmp" && mv -f "$J/analyzed.bin.tmp" "$J/analyzed.bin"
cp "$W/report.json" "$J/report.json.tmp" && mv -f "$J/report.json.tmp" "$J/report.json"
finish_log
state done "Analysis finished."
