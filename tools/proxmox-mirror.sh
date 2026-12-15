#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
#
# Mirror the traffic of every VM and container on a Proxmox bridge to the LanPulse VM, so LanPulse's exploit and
# flood detection can see attacks *between* VMs (e.g. a Kali VM exploiting a Windows VM). Traffic between two VMs on
# the same bridge never leaves the Proxmox host: no switch mirror port and no router ever sees it.
#
# Run on the Proxmox host as root:
#   sh proxmox-mirror.sh start <LanPulse VMID> [bridge]     # bridge defaults to vmbr0
#   sh proxmox-mirror.sh stop  <LanPulse VMID> [bridge]
#   sh proxmox-mirror.sh status
#
# It only copies packets (tc "mirred mirror"); nothing is redirected or dropped, and the VMs don't notice. Copies are
# delivered to the LanPulse VM's first network card. Run "start" again after starting new VMs (it is safe to repeat),
# and "stop" to undo it. Nothing survives a reboot of the Proxmox host.
set -eu

cmd=${1:-}
vmid=${2:-}
bridge=${3:-vmbr0}

usage() { echo "usage: $0 start|stop <LanPulse VMID> [bridge] | status" >&2; exit 2; }

ports() {    # every VM tap / container veth on the bridge, except LanPulse's own
	for p in /sys/class/net/"$bridge"/brif/*; do
		p=$(basename "$p")
		case "$p" in
			tap"$vmid"i*|veth"$vmid"i*) ;;
			tap*|veth*) echo "$p" ;;
		esac
	done
}

case "$cmd" in
	start|stop) [ -n "$vmid" ] || usage ;;
	status) tc -s filter show 2>/dev/null | grep -B2 -A3 "mirred" || echo "No mirroring set up."; exit 0 ;;
	*) usage ;;
esac

[ -d /sys/class/net/"$bridge" ] || { echo "No bridge $bridge on this host." >&2; exit 1; }
target="tap${vmid}i0"
[ -d /sys/class/net/"$target" ] || target="veth${vmid}i0"
[ -d /sys/class/net/"$target" ] || { echo "Can't find the network card of VM/CT $vmid (tap${vmid}i0). Is it running?" >&2; exit 1; }

for p in $(ports); do
	if [ "$cmd" = start ]; then
		tc qdisc add dev "$p" ingress 2>/dev/null || true
		tc filter del dev "$p" parent ffff: pref 49 2>/dev/null || true
		tc filter add dev "$p" parent ffff: pref 49 matchall action mirred egress mirror dev "$target"
		echo "mirroring $p -> $target"
	else
		tc filter del dev "$p" parent ffff: pref 49 2>/dev/null || true
		echo "stopped $p"
	fi
done
[ "$cmd" = start ] && echo "Done. In LanPulse, Threats > Exploits and floods should say it checks every device's traffic within a minute or two."
exit 0
