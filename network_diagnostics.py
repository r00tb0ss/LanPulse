# SPDX-License-Identifier: GPL-2.0-or-later
"""Small, pure helpers for durable per-network discovery diagnostics."""
from __future__ import annotations

import time


def successful_scan(previous: dict, network: dict, duration_ms: int, devices_found: int,
                    scanned_at: float | None = None) -> dict:
    """Record a successful scan without discarding earlier metadata."""
    return {**(previous or {}), "id": str(network["id"]), "cidr": str(network["cidr"]),
            "status": "success", "method": network.get("scan_method", ""),
            "iface": network.get("iface") or "", "gateway": network.get("gateway") or "",
            "local_ip": network.get("local_ip") or "",
            "last_successful_scan": float(scanned_at if scanned_at is not None else time.time()),
            "duration_ms": max(0, int(duration_ms)), "devices_found": max(0, int(devices_found)),
            "last_error": "", "reason": ""}


def failed_scan(previous: dict, network: dict, duration_ms: int, error: str) -> dict:
    """Record the latest failure while preserving the last known successful scan."""
    message = str(error or "Unknown discovery error")[:240]
    iface = network.get("iface") or ""
    reason = "Discovery failed on " + (iface or "selected route") + ": " + message
    return {**(previous or {}), "id": str(network["id"]), "cidr": str(network["cidr"]),
            "status": "error", "method": network.get("scan_method", ""),
            "iface": iface, "gateway": network.get("gateway") or "",
            "local_ip": network.get("local_ip") or "",
            "duration_ms": max(0, int(duration_ms)), "last_error": message, "reason": reason}


def paused_scan(previous: dict, network: dict) -> dict:
    """Mark a network paused without erasing its last successful scan."""
    prior = previous or {}
    return {**prior, "id": str(network.get("id") or prior.get("id") or ""),
            "cidr": network.get("cidr") or prior.get("cidr", ""), "status": "paused",
            "method": network.get("scan_method") or prior.get("method", ""),
            "iface": network.get("iface") or prior.get("iface", ""),
            "gateway": network.get("gateway") or prior.get("gateway", ""),
            "local_ip": network.get("local_ip") or prior.get("local_ip", ""),
            "reason": str(network.get("reason") or network.get("status") or "Scanning is paused.")[:300]}
