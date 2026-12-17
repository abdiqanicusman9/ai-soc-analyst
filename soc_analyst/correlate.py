"""Group related alerts into incidents.

Two alerts belong to the same incident when they share a meaningful entity
(the same source IP or user, or the same host) and happened within
`window` of each other. Links are followed transitively, so a chain
Linux -> AWS -> Windows connected by one attacker IP becomes one incident.
"""

from __future__ import annotations

import ipaddress
import json
from datetime import timedelta
from pathlib import Path

from .models import Alert, Incident

# entity values too generic to link alerts on
IGNORED_USERS = {"", "-", "system", "local service", "network service", "anonymous logon"}


def _is_linkable_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_loopback or addr.is_unspecified)


def _keys(alert: Alert) -> set:
    keys = set()
    if alert.src_ip and _is_linkable_ip(alert.src_ip):
        keys.add(("ip", alert.src_ip))
    for user in (u.strip() for u in alert.user.split(",")):
        if user.lower() not in IGNORED_USERS and user != "...":
            keys.add(("user", user.lower()))
    if alert.host:
        keys.add(("host", alert.host.lower()))
    return keys


def load_alerts(path) -> list[Alert]:
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if isinstance(data, dict):
        data = data.get("alerts", [])
    return sorted((Alert.from_dict(d) for d in data), key=lambda a: a.first_seen)


def correlate(alerts: list[Alert], window: timedelta = timedelta(hours=2)) -> list[Incident]:
    parent = list(range(len(alerts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    keys = [_keys(a) for a in alerts]
    for i in range(len(alerts)):
        for j in range(i + 1, len(alerts)):
            gap = abs(alerts[j].first_seen - alerts[i].last_seen)
            if gap <= window and keys[i] & keys[j]:
                parent[find(j)] = find(i)

    groups: dict[int, list[Alert]] = {}
    for i, a in enumerate(alerts):
        groups.setdefault(find(i), []).append(a)

    incidents = sorted(groups.values(), key=lambda g: min(a.first_seen for a in g))
    return [Incident(id=f"INC-{n:03d}", alerts=sorted(g, key=lambda a: a.first_seen))
            for n, g in enumerate(incidents, start=1)]
