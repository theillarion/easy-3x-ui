"""Identify managed inbounds by listener and plan Host repair."""

import json
from collections.abc import Mapping, Sequence
from copy import deepcopy
from typing import Any

from setup3ui.panel.api import PanelAPI
from setup3ui.panel.inbounds import host_remark, pinned_host_remark, prepare_host

INBOUND_LIST = "panel/api/inbounds/list"
HostChange = tuple[str, dict[str, Any]]


def read_inbounds(api: PanelAPI) -> list[dict[str, Any]]:
    """Read inbounds and decode stream settings without displaying credentials."""
    items = api.call(INBOUND_LIST, sensitive=True)
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise ValueError("3x-ui did not return its inbounds.")
    items = deepcopy(items)
    for item in items:
        for field in ("streamSettings", "sniffing"):
            value = item.get(field)
            if isinstance(value, str):
                item[field] = json.loads(value or "{}")
    return items


def listener(
    inbounds: Sequence[dict[str, Any]], port: int, transport: str, security: str, *, node: int | None = None,
) -> dict[str, Any]:
    """Find one VLESS listener without relying on its current tag."""
    networks = {"tcp", "raw"} if transport == "tcp" else {transport}
    matches = [
        item for item in inbounds
        if (item.get("nodeId") or None) == node and item.get("port") == port
        and item.get("protocol") == "vless" and isinstance(item.get("streamSettings"), dict)
        and item["streamSettings"].get("network") in networks
        and item["streamSettings"].get("security") == security
    ]
    if len(matches) != 1 or type(matches[0].get("id")) is not int or not matches[0].get("tag"):
        raise ValueError(f"Expected one VLESS {transport}/{security} listener on port {port}, got {len(matches)}.")
    return matches[0]


def _pinned_host_remark(address: str, inbound: Mapping[str, Any]) -> str:
    """Derive '<transit>→<exit-slug>' from a pinned inbound's SNI domain, falling back to '<transit>'."""
    stream = inbound.get("streamSettings")
    reality = stream.get("realitySettings") if isinstance(stream, Mapping) else None
    names = reality.get("serverNames") if isinstance(reality, Mapping) else None
    if isinstance(names, Sequence) and not isinstance(names, (str, bytes)) and names:
        first = names[0]
        if isinstance(first, str) and first.strip():
            return pinned_host_remark(address, host_remark(first.strip()))
    return host_remark(address)


def panel_host_changes(
    api: PanelAPI, config: Mapping[str, Any], *, node_name: str | None = None,
) -> list[HostChange]:
    """Reconcile explicitly configured node endpoints on the central panel."""
    hosts = [
        host for host in config.get("subscription_hosts") or ()
        if node_name is None or host["node"] == node_name
    ]
    if not hosts:
        return []
    nodes = api.call("panel/api/nodes/list", sensitive=True)
    if not isinstance(nodes, list):
        raise ValueError("3x-ui did not return its nodes.")
    inbounds = read_inbounds(api)
    changes = []
    for host in hosts:
        matches = [
            node for node in nodes if isinstance(node, dict) and not node.get("transitive")
            and node.get("name") == host["node"]
        ]
        if len(matches) != 1 or type(matches[0].get("id")) is not int:
            raise ValueError(f"Expected one node named {host['node']} on the panel.")
        endpoints = [
            ("tcp", host["tcp_inbound_port"], host["tcp_port"], False),
            ("xhttp", host["xhttp_inbound_port"], host["xhttp_port"], False),
        ]
        if "warp_inbound_port" in host:
            endpoints.append(("tcp", host["warp_inbound_port"], host["warp_port"], False))
        for port in host.get("pinned_tcp_inbound_ports", ()):
            endpoints.append(("tcp", port, host["tcp_port"], True))
        for port in host.get("pinned_xhttp_inbound_ports", ()):
            endpoints.append(("xhttp", port, host["xhttp_port"], True))
        for transport, inbound_port, public_port, is_pinned in endpoints:
            inbound = listener(inbounds, inbound_port, transport, "reality", node=matches[0]["id"])
            label = _pinned_host_remark(host["address"], inbound) if is_pinned else None
            change = prepare_host(
                api, inbound["id"], host["address"], public_port, xhttp=transport == "xhttp", remark=label,
            )
            if change:
                changes.append(change)
    return changes


def retag_template(template: Mapping[str, Any], aliases: Mapping[str, str]) -> dict[str, Any]:
    """Rename route selectors and loopback target references in an Xray template."""
    updated = deepcopy(dict(template))
    for rule in updated.get("routing", {}).get("rules", []):
        if isinstance(rule.get("inboundTag"), list):
            rule["inboundTag"] = list(dict.fromkeys(aliases.get(tag, tag) for tag in rule["inboundTag"]))
    for outbound in updated.get("outbounds", []):
        if outbound.get("protocol", "").lower() == "loopback":
            settings = outbound.get("settings") or {}
            tag = settings.get("inboundTag")
            if tag in aliases:
                settings["inboundTag"] = aliases[tag]
    return updated
