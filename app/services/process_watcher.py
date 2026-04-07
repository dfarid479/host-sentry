"""
Process watcher — snapshots listening sockets and established outbound connections.
Diffs against the previous snapshot and alerts on:
  - New listener on an unexpected interface
  - New outbound connection to an IP outside the allowlist
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import subprocess
from typing import Callable, Coroutine, Dict, List, Optional

from app.config import settings
from app.database import storage
from app.models.schemas import Alert, AlertCategory, Severity

logger = logging.getLogger(__name__)

_STATE_KEY_LISTENERS = "process_watcher.last_listeners"
_STATE_KEY_OUTBOUND = "process_watcher.last_outbound"


def _parse_ss() -> Dict[str, List[Dict]]:
    """Run `ss -tulnp` and `ss -tan state established` and parse output."""
    listeners = []
    established = []

    try:
        out = subprocess.check_output(
            ["ss", "-tulnp"], text=True, stderr=subprocess.DEVNULL
        )
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 5:
                continue
            listeners.append({
                "netid": parts[0],
                "local": parts[4],
                "process": parts[-1] if "users:" in parts[-1] else "",
            })
    except Exception as e:
        logger.warning("ss -tulnp failed: %s", e)

    try:
        out = subprocess.check_output(
            ["ss", "-tan", "state", "established"], text=True, stderr=subprocess.DEVNULL
        )
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 5:
                continue
            established.append({
                "local": parts[3],
                "peer": parts[4],
            })
    except Exception as e:
        logger.warning("ss established failed: %s", e)

    return {"listeners": listeners, "established": established}


def _allowed_outbound_networks():
    nets = []
    for cidr in settings.allowed_outbound_ips.split(","):
        cidr = cidr.strip()
        try:
            nets.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            pass
    return nets


def _ip_allowed(ip_str: str, allowed_nets) -> bool:
    # Strip port: handle both 1.2.3.4:port and [::1]:port
    m = re.match(r"^([\d.]+):\d+$", ip_str) or re.match(r"^\[([\w:]+)\]:\d+$", ip_str)
    if m:
        ip_str = m.group(1)
    try:
        ip = ipaddress.ip_address(ip_str)
        return any(ip in net for net in allowed_nets)
    except ValueError:
        return True  # skip non-parseable (e.g. "*")


def _allowed_listener(local_addr: str) -> bool:
    allowed = [a.strip() for a in settings.allowed_listener_addrs.split(",")]
    for a in allowed:
        if local_addr.startswith(a):
            return True
    # 0.0.0.0 is NOT in the allowed list by default — it means exposed on all interfaces
    return False


async def run_process_check(
    raise_alert: Callable[[Alert], Coroutine],
) -> int:
    snapshot = _parse_ss()
    allowed_nets = _allowed_outbound_networks()
    alerts_raised = 0

    # Load previous snapshots from state
    prev_listeners_raw = await storage.get_state(_STATE_KEY_LISTENERS)
    prev_outbound_raw = await storage.get_state(_STATE_KEY_OUTBOUND)
    prev_listeners = json.loads(prev_listeners_raw) if prev_listeners_raw else []
    prev_outbound = json.loads(prev_outbound_raw) if prev_outbound_raw else []

    prev_listener_addrs = {l["local"] for l in prev_listeners}
    prev_outbound_peers = {e["peer"] for e in prev_outbound}

    # Check listeners
    for listener in snapshot["listeners"]:
        local = listener["local"]
        if not _allowed_listener(local):
            if local not in prev_listener_addrs:
                # New unexpected listener
                alert = Alert(
                    severity=Severity.high,
                    category=AlertCategory.process,
                    title=f"New listener on unexpected interface: {local}",
                    detail=(
                        f"Protocol: {listener['netid']}\n"
                        f"Address: {local}\n"
                        f"Process: {listener['process']}\n"
                        "Service is bound to an interface outside the allowed list "
                        "(expected: 127.0.0.1 or 10.255.255.254)."
                    ),
                    raw=listener,
                )
                await raise_alert(alert)
                alerts_raised += 1

    # Check outbound connections
    for conn in snapshot["established"]:
        peer = conn["peer"]
        if not _ip_allowed(peer, allowed_nets):
            if peer not in prev_outbound_peers:
                alert = Alert(
                    severity=Severity.medium,
                    category=AlertCategory.process,
                    title=f"Outbound connection to unlisted IP: {peer}",
                    detail=(
                        f"Local: {conn['local']}\n"
                        f"Peer: {peer}\n"
                        "Destination is outside the configured allowlist. "
                        "Investigate the process holding this connection."
                    ),
                    raw=conn,
                )
                await raise_alert(alert)
                alerts_raised += 1

    # Persist current snapshot as new baseline
    await storage.set_state(_STATE_KEY_LISTENERS, json.dumps(snapshot["listeners"]))
    await storage.set_state(_STATE_KEY_OUTBOUND, json.dumps(snapshot["established"]))

    logger.info("Process check complete: %d alerts raised", alerts_raised)
    return alerts_raised
