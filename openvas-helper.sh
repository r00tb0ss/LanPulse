#!/bin/bash
# LanPulse OpenVAS installer (root-only). Started by lanpulse-openvas.path when the dashboard writes a request file
# (Settings > Scanner). Installs Docker (if missing) and the official Greenbone Community Edition containers, updates their
# vulnerability feed, or removes them.
set -u
D=@DEST@/data/openvas
LOG=$D/log.txt
COMPOSE=$D/compose.yaml
PROJECT=greenbone-community-edition
URL=https://greenbone.github.io/docs/latest/_static/compose.yaml

state() {  # state <installing|done|failed> <message>
  printf '{"state": "%s", "action": "%s", "message": "%s", "t": %s}\n' "$1" "$ACTION" "$2" "$(date +%s)" > "$D/status.json.tmp" && mv -f "$D/status.json.tmp" "$D/status.json"
}
fail() { echo "!! $1" >> "$LOG"; state failed "$1 See the log below."; exit 1; }
dc() { docker compose -f "$COMPOSE" -p "$PROJECT" "$@"; }

[[ -f "$D/request" ]] || exit 0
ACTION=$(sed -n 's/.*"action": *"\([a-z]*\)".*/\1/p' "$D/request")
rm -f "$D/request"
: > "$LOG"; chmod 600 "$LOG"
exec >> "$LOG" 2>&1
echo "== OpenVAS $ACTION $(date) =="

if [[ "$ACTION" == "remove" ]]; then
  state installing "Removing OpenVAS…"
  [[ -f "$COMPOSE" ]] && dc down -v
  rm -rf "$D/gvmd" "$COMPOSE" "$D/admin.pw"
  state done "OpenVAS was removed."
  exit 0
fi

if [[ "$ACTION" == "update" ]]; then
  # Greenbone ships its feed as data containers: pull the new ones and start them, and they copy the feed into the
  # volumes; the running scanner and gvmd then load it by themselves. Nothing else is touched, so no scan history is lost.
  KEPT="OpenVAS keeps using the feed it already has."
  FEED="notus-data vulnerability-tests scap-data dfn-cert-data cert-bund-data report-formats data-objects"
  LBL="label=com.docker.compose.project=$PROJECT"
  state installing "Checking the OpenVAS containers…"
  docker compose version >/dev/null 2>&1 || fail "Docker Compose isn't available. $KEPT"
  vt=$(docker ps -aq --filter "$LBL" --filter "label=com.docker.compose.service=vulnerability-tests" | head -1)
  [[ -n "$vt" ]] || fail "OpenVAS's containers aren't on this server, so there is no feed to update."
  free_gb=$(df -BG --output=avail /var/lib 2>/dev/null | tail -1 | tr -dc 0-9)
  (( ${free_gb:-0} >= 5 )) || fail "Updating the feed needs about 5 GB of free disk space and this machine has ${free_gb:-0} GB. $KEPT"

  # Use a fresh official compose file in a root-only folder, not the one in the data folder: the dashboard can write
  # there, and a compose file run as root could do anything.
  TMP=$(mktemp -d) || fail "Couldn't create a temporary folder. $KEPT"
  trap 'rm -rf "$TMP"' EXIT
  COMPOSE=$TMP/compose.yaml
  curl -fsSL --max-time 60 "$URL" -o "$COMPOSE" || fail "Couldn't download the Greenbone compose file from greenbone.github.io. $KEPT"
  have=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$vt" | sed -n 's/^FEED_RELEASE=//p' | head -1)
  want=$(sed -n 's/.*FEED_RELEASE: *"\{0,1\}\([0-9.]*\).*/\1/p' "$COMPOSE" | head -1)
  [[ -z "$have" || -z "$want" || "$have" == "$want" ]] \
    || fail "Greenbone's feed is now made for a newer scanner (feed release $want, this one uses $have). Remove OpenVAS and install it again to move to it. $KEPT"
  all=$(dc config --services) || fail "Docker couldn't read the Greenbone compose file. $KEPT"
  svcs=""
  for s in $FEED; do grep -qx "$s" <<< "$all" && svcs="$svcs $s"; done
  [[ " $svcs " == *" vulnerability-tests "* ]] || fail "Greenbone changed its compose file layout, so LanPulse can't update the feed safely. Please report this. $KEPT"
  ids() { docker ps -aq --no-trunc --filter "$LBL" | xargs -r docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}} {{.Image}}' \
            | while read -r s id; do [[ " $svcs " == *" $s "* ]] && echo "$id"; done | sort -u; }
  old=$(ids)

  pulled=""
  for i in 1 2 3; do
    state installing "Downloading the latest vulnerability feed (attempt $i of 3)…"
    # shellcheck disable=SC2086
    if dc pull $svcs; then pulled=1; break; fi
    (( i < 3 )) && { echo "-- download attempt $i failed; retrying in 60 seconds"; sleep 60; }
  done
  [[ -n "$pulled" ]] || fail "Downloading the feed kept failing. Check this server's internet access and DNS (registry.community.greenbone.net), then try again. $KEPT"
  started=""
  for i in 1 2 3 4 5; do
    state installing "Handing the new feed to OpenVAS (attempt $i of 5)…"
    # shellcheck disable=SC2086
    if dc up -d $svcs; then started=1; break; fi
    (( i < 5 )) && { echo "-- feed containers not healthy yet (attempt $i); waiting 1 minute"; sleep 60; }
  done
  [[ -n "$started" ]] || fail "The new feed was downloaded, but its containers didn't start properly. Press Update feed now to try again."
  new=$(ids)
  if [[ "$old" == "$new" ]]; then
    state done "Greenbone has no newer feed than the one already installed."
  else
    # The replaced feed images are several GB. Without -f, Docker refuses to delete any that something still uses.
    for id in $old; do grep -qx "$id" <<< "$new" || docker rmi "$id" >/dev/null 2>&1 || true; done
    state done "New feed downloaded. OpenVAS is loading it in the background, which can take from a few minutes to a few hours."
  fi
  echo "== done =="
  exit 0
fi
[[ "$ACTION" == "install" ]] || fail "Unknown request."

state installing "Checking this machine…"
mem_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
(( mem_mb >= 3500 )) || fail "OpenVAS needs about 4 GB of RAM and this machine has ${mem_mb} MB."
mkdir -p "$D"
free_gb=$(df -BG --output=avail /var/lib 2>/dev/null | tail -1 | tr -dc 0-9)
(( ${free_gb:-0} >= 15 )) || fail "OpenVAS needs about 15 GB of free disk space and this machine has ${free_gb:-0} GB."

if ! docker compose version >/dev/null 2>&1; then
  state installing "Installing Docker…"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq || fail "apt-get update failed."
  apt-get install -y -qq docker.io docker-compose-v2 || apt-get install -y -qq docker.io docker-compose-plugin \
    || fail "Couldn't install Docker with Compose from your package sources."
  systemctl enable --now docker || fail "Docker didn't start."
fi
docker compose version >/dev/null 2>&1 || fail "Docker Compose isn't available."

state installing "Downloading the Greenbone configuration…"
mkdir -p "$D/gvmd"
chmod 755 "$D/gvmd"
curl -fsSL --max-time 60 "$URL" -o "$COMPOSE.new" || fail "Couldn't download the Greenbone compose file from greenbone.github.io."
grep -q 'gvmd_socket_vol:/run/gvmd' "$COMPOSE.new" \
  || fail "Greenbone changed its compose file layout, so LanPulse can't connect it safely. Please report this."
# Put the gvmd control socket where LanPulse can reach it (the web UI stays on 127.0.0.1 only).
sed -i "s#gvmd_socket_vol:/run/gvmd#$D/gvmd:/run/gvmd#g" "$COMPOSE.new"
mv -f "$COMPOSE.new" "$COMPOSE"
chmod 600 "$COMPOSE"

state installing "Downloading and starting OpenVAS (several GB, this takes a while)…"
# Large downloads often fail once on a slow or flaky route to the registry; layers already fetched are kept, so retry.
pulled=""
for i in 1 2 3 4 5 6; do
  state installing "Downloading OpenVAS containers (attempt $i of 6; several GB, this takes a while)…"
  if dc pull; then pulled=1; break; fi
  echo "-- download attempt $i failed; retrying in 60 seconds"
  sleep 60
done
[[ -n "$pulled" ]] || fail "Downloading the Greenbone containers kept failing (the connection to registry.community.greenbone.net timed out). Check this server's internet access, DNS and IPv6, then press Install again; progress is kept."
# The data containers (scap-data, cert-bund-data, ...) sync Greenbone's feed on first start. That can take longer than
# Docker waits, which makes "up" report a dependency as unhealthy even though it is still working. Retry for a while.
started=""
for i in $(seq 1 30); do
  state installing "Starting OpenVAS and syncing its data (attempt $i of 30; the first start can take up to an hour)…"
  if dc up -d; then started=1; break; fi
  echo "-- containers not healthy yet (attempt $i); waiting 2 minutes"
  sleep 120
done
[[ -n "$started" ]] || fail "OpenVAS's data containers never became healthy. Check this server's internet access (the feed uses rsync on port 873) and the log of greenbone-community-edition-scap-data-1."

state installing "Creating the admin login…"
PW=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)
ok=""
for i in $(seq 1 60); do
  if dc exec -T -u gvmd gvmd gvmd --user=admin --new-password="$PW" >/dev/null 2>&1; then ok=1; break; fi
  sleep 10
done
[[ -n "$ok" ]] || fail "OpenVAS started but its admin account couldn't be set up."
umask 077
printf '%s' "$PW" > "$D/admin.pw"

state done "Installed. OpenVAS is now downloading its vulnerability feed, which takes 30 to 90 minutes the first time. Scans become available when it says Ready."
echo "== done =="
