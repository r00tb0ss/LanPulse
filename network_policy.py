# SPDX-License-Identifier: GPL-2.0-or-later
"""Approval, persistence and route-revalidation policy for managed scan networks."""
from __future__ import annotations

import hashlib
import ipaddress
import re


def _private_v4(value: str):
    try:
        net = ipaddress.ip_network(str(value), strict=False)
    except (TypeError, ValueError):
        return None
    private = (ipaddress.ip_network("10.0.0.0/8"),
               ipaddress.ip_network("172.16.0.0/12"),
               ipaddress.ip_network("192.168.0.0/16"))
    if net.version != 4 or net.prefixlen < 16 or net.prefixlen > 30:
        return None
    return net if any(net.subnet_of(parent) for parent in private) else None


def _manual_id(cidr: str, iface: str) -> str:
    return "manual-" + hashlib.sha256(f"{iface}|{cidr}".encode()).hexdigest()[:12]


def clean_managed_networks(incoming, current=(), inventory=None):
    """Validate persisted network choices; never auto-approve a newly discovered network.

    Existing legacy iface/subnet settings are migrated separately by the caller. Discovered
    networks must match the current inventory exactly. Manual networks are explicit CIDRs.
    """
    inventory = inventory if isinstance(inventory, dict) else {}
    known = {str(x.get("id")): x for x in inventory.get("networks", [])
             if isinstance(x, dict) and x.get("id")}
    if not isinstance(incoming, list):
        return list(current or []), ["networks must be a list"]
    if len(incoming) > 64:
        return list(current or []), ["at most 64 networks can be configured"]

    old = {str(x.get("id")): x for x in (current or []) if isinstance(x, dict) and x.get("id")}
    cleaned, errors, seen = [], [], set()
    for row in incoming:
        if not isinstance(row, dict):
            errors.append("network entries must be objects")
            continue
        raw_cidr = str(row.get("cidr") or "").strip()
        net = _private_v4(raw_cidr)
        if net is None:
            errors.append(f"invalid or non-private IPv4 CIDR: {raw_cidr[:48]}")
            continue
        cidr = str(net)
        iface = str(row.get("iface") or "").strip()[:32]
        if iface and not re.fullmatch(r"[A-Za-z0-9_.:-]{1,32}", iface):
            errors.append(f"invalid interface for {cidr}")
            continue
        source = str(row.get("source") or "manual")
        if source not in ("manual", "interface", "route"):
            errors.append(f"invalid source for {cidr}")
            continue
        if source == "manual":
            ident = str(row.get("id") or _manual_id(cidr, iface))[:48]
            if not ident.startswith("manual-"):
                ident = _manual_id(cidr, iface)
            match = None
        else:
            ident = str(row.get("id") or "")[:48]
            match = known.get(ident)
            prior = old.get(ident, {})
            if not match or str(match.get("cidr")) != cidr or str(match.get("iface") or "") != iface:
                if prior:
                    if ident in seen:
                        errors.append(f"duplicate network entry: {cidr}")
                        continue
                    seen.add(ident)
                    cleaned.append({**prior, "approved": False, "enabled": False})
                    continue
                errors.append(f"discovered network {cidr} no longer matches the current interface/route inventory")
                continue
        if ident in seen:
            errors.append(f"duplicate network entry: {cidr}")
            continue
        seen.add(ident)
        prior = old.get(ident, {})
        approved = row.get("approved") is True if "approved" in row else prior.get("approved") is True
        enabled = (row.get("enabled") is True if "enabled" in row else prior.get("enabled") is True) and approved
        name = re.sub(r"[\x00-\x1f\x7f]", "", str(row.get("name") or prior.get("name") or cidr)).strip()[:48] or cidr
        cleaned.append({"id": ident, "name": name, "cidr": cidr, "iface": iface,
                        "source": source, "approved": approved, "enabled": enabled,
                        "overlap_confirmed": row.get("overlap_confirmed") is True if "overlap_confirmed" in row else prior.get("overlap_confirmed") is True})
    return cleaned, errors


def _legacy_subnet_entry(inventory, configured, result, legacy_iface="", legacy_subnet=""):
    """Keep scanning the Settings > System subnet when it is narrower than the interface's own network.

    Before multi-network support LanPulse swept that subnet on that interface. When the interface carries a
    larger prefix (a /16 narrowed to /24, or a subnet typed in Settings) no discovered network equals it, and
    without this entry the sweep found nothing at all and every device went offline.
    """
    try:
        target = ipaddress.ip_network(str(legacy_subnet), strict=False) if legacy_subnet else None
    except ValueError:
        target = None
    if target is None or target.version != 4:
        return None
    for x in result:
        try:
            covered = x.get("approved") and x.get("enabled") and target.subnet_of(
                ipaddress.ip_network(str(x.get("cidr")), strict=False))
        except (TypeError, ValueError):
            covered = False
        if covered:
            return None
    if any(str(x.get("cidr")) == str(target) for x in configured if isinstance(x, dict)):
        return None
    for item in (inventory or {}).get("networks", []):
        if not isinstance(item, dict) or item.get("kind") != "direct":
            continue
        if legacy_iface and str(item.get("iface") or "") != str(legacy_iface):
            continue
        try:
            net = ipaddress.ip_network(str(item.get("cidr")), strict=False)
        except ValueError:
            continue
        if net.version == 4 and target != net and target.subnet_of(net):
            iface = str(item.get("iface") or "")
            return {"id": "legacy-" + hashlib.sha256(f"{iface}|{target}".encode()).hexdigest()[:12],
                    "name": f"{iface} · {target}", "cidr": str(target), "iface": iface,
                    "gateway": item.get("gateway", ""), "local_ip": item.get("local_ip", ""),
                    "source": "manual", "kind": "manual", "scan_method": "arp", "legacy": True,
                    "approved": True, "enabled": True, "overlap_confirmed": False, "status": "ready"}
    return None


def reconcile_networks(inventory, configured=(), legacy_iface="", legacy_subnet=""):
    """Merge current discovery with saved policy; only legacy primary subnet stays enabled by default."""
    configured = {str(x.get("id")): x for x in configured if isinstance(x, dict) and x.get("id")}
    result = []
    for item in (inventory or {}).get("networks", []):
        if not isinstance(item, dict) or not item.get("id"):
            continue
        ident = str(item["id"])
        saved = configured.get(ident)
        legacy = (str(item.get("cidr")) == str(legacy_subnet) and
                  (not legacy_iface or str(item.get("iface") or "") == str(legacy_iface)))
        result.append({**item, "approved": bool(saved.get("approved")) if saved else legacy,
                       "enabled": bool(saved.get("enabled")) if saved else legacy,
                       "overlap_confirmed": bool(saved.get("overlap_confirmed")) if saved else False,
                       "status": "ready" if saved or legacy else "approval-required"})
    legacy = _legacy_subnet_entry(inventory, configured.values(), result, legacy_iface, legacy_subnet)
    if legacy:
        result.append(legacy)
    for item in configured.values():
        if any(x.get("id") == item.get("id") for x in result):
            continue
        if item.get("source") == "manual":
            result.append({**item, "kind": "manual", "scan_method": "routed",
                           "status": "manual-review-required"})
        else:
            result.append({**item, "status": "unavailable",
                           "reason": "The saved interface or route is no longer present; scanning is paused."})
    return result


def scan_eligibility(configured, inventory):
    """Return only approved networks whose current route/interface still matches exactly.

    This is intentionally a gate, not a scanner: callers must use the returned scan_method
    and must not fall back to a different interface when a configured route disappears.
    """
    current = [x for x in (inventory or {}).get("networks", []) if isinstance(x, dict) and x.get("id")]
    by_id = {str(x.get("id")): x for x in current}
    eligible, unavailable = [], []
    candidates = []
    for item in configured or []:
        if not isinstance(item, dict) or not item.get("enabled") or not item.get("approved"):
            continue
        ident = str(item.get("id") or "")
        live = by_id.get(ident)
        if item.get("source") == "manual":
            try:
                target = ipaddress.ip_network(str(item.get("cidr")), strict=False)
            except ValueError:
                target = None
            matches = []
            if target:
                for route in current:
                    try:
                        routed = ipaddress.ip_network(str(route.get("cidr")), strict=False)
                    except ValueError:
                        continue
                    if (routed.version == target.version and target.subnet_of(routed) and
                            (not item.get("iface") or str(item.get("iface")) == str(route.get("iface") or ""))):
                        matches.append((routed.prefixlen, route))
            best_prefix = max((pair[0] for pair in matches), default=-1)
            best_matches = [route for prefix, route in matches if prefix == best_prefix]
            manual_route_ambiguous = len(best_matches) > 1
            live = best_matches[0] if len(best_matches) == 1 else None
        if (not live or
                (item.get("source") != "manual" and str(live.get("cidr")) != str(item.get("cidr"))) or
                (item.get("source") != "manual" and str(live.get("iface") or "") != str(item.get("iface") or ""))):
            reason = ("The manual CIDR matches multiple equally specific routes; pin it to an interface before scanning."
                      if item.get("source") == "manual" and manual_route_ambiguous else
                      "The configured network or route is no longer present; scanning is paused.")
            unavailable.append({**item, "status": "unavailable", "reason": reason})
            continue
        try:
            target_net = ipaddress.ip_network(str(item.get("cidr")), strict=False)
        except ValueError:
            target_net = None
        method = "arp" if live.get("kind") == "direct" else "routed" if live.get("kind") == "routed" else ""
        if target_net is None or target_net.version != 4:
            unavailable.append({**item, "status": "unsupported", "reason": "Active discovery currently supports private IPv4 ranges only."})
            continue
        if target_net.num_addresses > 16384:
            unavailable.append({**item, "status": "range-too-large", "reason": "This network exceeds the 16,384-address discovery limit; narrow the CIDR before enabling it."})
            continue
        if not method:
            unavailable.append({**item, "status": "unavailable", "reason": "The current network has no supported discovery path."})
            continue
        candidates.append(({**item, "scan_method": method, "status": "ready"}, ipaddress.ip_network(str(item["cidr"]), strict=False)))
    blocked = set()
    for i, (left, a) in enumerate(candidates):
        for right, b in candidates[i + 1:]:
            if a.version == b.version and a.overlaps(b) and not (
                    left.get("overlap_confirmed") and right.get("overlap_confirmed")):
                blocked.add(left["id"])
                blocked.add(right["id"])
    for item, _net in candidates:
        if item["id"] in blocked:
            unavailable.append({**item, "status": "overlap-review-required",
                                "reason": "This range overlaps another enabled network. Confirm the overlap on both entries before scanning."})
        else:
            eligible.append(item)
    return {"eligible": eligible, "unavailable": unavailable}
