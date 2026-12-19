"""Identify managed inbounds by listener and plan Host repair."""

import json
import re
from collections.abc import Mapping, Sequence
from copy import deepcopy
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from setup3ui.panel.api import PanelAPI
from setup3ui.panel.inbounds import host_remark, pinned_host_remark, prepare_host

INBOUND_LIST = "panel/api/inbounds/list"
HostChange = tuple[str, dict[str, Any]]
MANAGED_TCP_TAG = re.compile(r"^in-\d+-tcp$")
MANAGED_XHTTP_TAG = re.compile(r"^in-\d+-xhttp$")
MANAGED_WARP_TAG = re.compile(r"^in-\d+-tcp-warp$")
MANAGED_PINNED_TCP_TAG = re.compile(r"^in-\d+-tcp-([a-z0-9-]+)$")
MANAGED_PINNED_XHTTP_TAG = re.compile(r"^in-\d+-xhttp-([a-z0-9-]+)$")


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


def _decode_stream(raw: object) -> Mapping[str, Any]:
    if isinstance(raw, str):
        try:
            decoded = json.loads(raw or "{}")
        except ValueError:
            return {}
        return decoded if isinstance(decoded, Mapping) else {}
    return raw if isinstance(raw, Mapping) else {}


def _public_address_from_inbounds(inbounds: Sequence[Mapping[str, Any]], node_url: str) -> str:
    for item in inbounds:
        stream = _decode_stream(item.get("streamSettings"))
        if stream.get("security") != "reality" or stream.get("network") not in {"tcp", "raw"}:
            continue
        proxies = stream.get("externalProxy")
        if isinstance(proxies, Sequence) and not isinstance(proxies, (str, bytes)) and proxies:
            first = proxies[0]
            if isinstance(first, Mapping) and isinstance(first.get("dest"), str) and first["dest"].strip():
                return first["dest"].strip()
    host = urlsplit(node_url).hostname or ""
    return host[7:] if host.startswith("master.") else host


def discover_node_host_endpoints(
    node_option: Mapping[str, Any],
    *,
    remote_inbounds: Sequence[Mapping[str, Any]] | None = None,
    address_override: str | None = None,
    tcp_port: int | None = None,
    xhttp_port: int | None = None,
) -> list[tuple[str, int, str, int, str | None]]:
    """Inspect a node's managed inbounds via node-sync API and plan Host endpoints."""
    from setup3ui.panel.nodes import INBOUNDS, _remote_call, read_token

    if remote_inbounds is None:
        token = read_token(Path(node_option["token_file"]))
        raw = _remote_call(node_option["url"], token, INBOUNDS)
        if not isinstance(raw, list) or not all(isinstance(item, dict) for item in raw):
            raise ValueError(f"Node {node_option['name']} did not return its inbounds.")
        remote_inbounds = raw

    address = address_override or _public_address_from_inbounds(remote_inbounds, node_option["url"])
    if not address:
        return []
    selected = node_option.get("inbounds")
    selected_tags = (
        set(selected)
        if isinstance(selected, Sequence) and not isinstance(selected, (str, bytes)) and list(selected) != ["all"]
        else None
    )

    endpoints: list[tuple[str, int, str, int, str | None]] = []
    seen: set[tuple[str, int]] = set()
    for item in remote_inbounds:
        if item.get("protocol") != "vless":
            continue
        port = item.get("port")
        tag = item.get("tag")
        if type(port) is not int or not 1 <= port <= 65535 or not isinstance(tag, str):
            continue
        if selected_tags is not None and tag not in selected_tags:
            continue
        stream = _decode_stream(item.get("streamSettings"))
        if stream.get("security") != "reality":
            continue
        is_local_backend = item.get("listen") == "127.0.0.1"
        net = stream.get("network")
        if net in {"tcp", "raw"}:
            transport = "tcp"
            if MANAGED_TCP_TAG.fullmatch(tag) or MANAGED_WARP_TAG.fullmatch(tag):
                label = None
            elif match := MANAGED_PINNED_TCP_TAG.fullmatch(tag):
                label = pinned_host_remark(address, match.group(1))
            else:
                continue
            proxy_port = None
            ext_proxy = stream.get("externalProxy")
            if isinstance(ext_proxy, list) and ext_proxy and isinstance(ext_proxy[0], Mapping):
                candidate = ext_proxy[0].get("port")
                if type(candidate) is int and 1 <= candidate <= 65535:
                    proxy_port = candidate
            public_port = (
                tcp_port
                if tcp_port is not None
                else (
                    proxy_port
                    if proxy_port is not None
                    else (
                        443
                        if (is_local_backend or MANAGED_WARP_TAG.fullmatch(tag) or MANAGED_PINNED_TCP_TAG.fullmatch(tag) or port == 8444)
                        else port
                    )
                )
            )
        elif net == "xhttp":
            transport = "xhttp"
            if MANAGED_XHTTP_TAG.fullmatch(tag):
                label = None
            elif (match := MANAGED_PINNED_XHTTP_TAG.fullmatch(tag)) and not match.group(1).startswith("cdn-"):
                label = pinned_host_remark(address, match.group(1))
            else:
                continue
            public_port = (
                xhttp_port
                if xhttp_port is not None
                else (8443 if (is_local_backend or MANAGED_PINNED_XHTTP_TAG.fullmatch(tag) or tag != f"in-{port}-xhttp") else port)
            )
        else:
            continue
        key = (transport, port)
        if key not in seen:
            seen.add(key)
            endpoints.append((transport, port, address, public_port, label))
    return endpoints


def panel_host_changes(
    api: PanelAPI, config: Mapping[str, Any], *, node_name: str | None = None, auto_discover: bool = True,
) -> list[HostChange]:
    """Reconcile configured and auto-discovered node endpoints on the central panel."""
    explicit_hosts = [
        host for host in config.get("subscription_hosts") or ()
        if node_name is None or host["node"] == node_name
    ]
    explicit_by_node = {host["node"]: host for host in explicit_hosts}
    panel_nodes = [
        node for node in config.get("panel_nodes") or ()
        if node_name is None or node["name"] == node_name
    ]
    panel_nodes_by_name = {node["name"]: node for node in panel_nodes}
    target_names = list(dict.fromkeys([
        *(host["node"] for host in explicit_hosts),
        *(node["name"] for node in panel_nodes if auto_discover),
    ]))
    if not target_names:
        return []

    nodes = api.call("panel/api/nodes/list", sensitive=True)
    if not isinstance(nodes, list):
        raise ValueError("3x-ui did not return its nodes.")
    inbounds = read_inbounds(api)
    changes = []
    for target in target_names:
        matches = [
            node for node in nodes if isinstance(node, dict) and not node.get("transitive")
            and node.get("name") == target
        ]
        if len(matches) != 1 or type(matches[0].get("id")) is not int:
            raise ValueError(f"Expected one node named {target} on the panel.")
        node_id = matches[0]["id"]
        endpoints: list[tuple[str, int, str, int, str | None]] = []
        seen_ports: set[tuple[str, int]] = set()
        host = explicit_by_node.get(target)
        if host is not None:
            raw_explicit = [
                ("tcp", host["tcp_inbound_port"], host["tcp_port"], False),
                ("xhttp", host["xhttp_inbound_port"], host["xhttp_port"], False),
            ]
            if "warp_inbound_port" in host:
                raw_explicit.append(("tcp", host["warp_inbound_port"], host["warp_port"], False))
            for port in host.get("pinned_tcp_inbound_ports", ()):
                raw_explicit.append(("tcp", port, host["tcp_port"], True))
            for port in host.get("pinned_xhttp_inbound_ports", ()):
                raw_explicit.append(("xhttp", port, host["xhttp_port"], True))
            for transport, inbound_port, public_port, is_pinned in raw_explicit:
                inbound = listener(inbounds, inbound_port, transport, "reality", node=node_id)
                label = _pinned_host_remark(host["address"], inbound) if is_pinned else None
                endpoints.append((transport, inbound_port, host["address"], public_port, label))
                seen_ports.add((transport, inbound_port))
        if auto_discover and target in panel_nodes_by_name:
            node_opt = panel_nodes_by_name[target]
            if host is None or Path(node_opt["token_file"]).is_file():
                discovered = discover_node_host_endpoints(
                    node_opt,
                    address_override=host["address"] if host else None,
                    tcp_port=host["tcp_port"] if host else None,
                    xhttp_port=host["xhttp_port"] if host else None,
                )
                for transport, inbound_port, address, public_port, label in discovered:
                    if (transport, inbound_port) not in seen_ports:
                        try:
                            listener(inbounds, inbound_port, transport, "reality", node=node_id)
                        except ValueError:
                            continue
                        endpoints.append((transport, inbound_port, address, public_port, label))
                        seen_ports.add((transport, inbound_port))
        for transport, inbound_port, address, public_port, label in endpoints:
            inbound = listener(inbounds, inbound_port, transport, "reality", node=node_id)
            change = prepare_host(
                api, inbound["id"], address, public_port, xhttp=transport == "xhttp", remark=label,
            )
            if change:
                changes.append(change)
        for item in inbounds:
            if (item.get("nodeId") or None) != node_id or item.get("protocol") != "vless" or type(item.get("id")) is not int:
                continue
            stream = _decode_stream(item.get("streamSettings"))
            if stream.get("network") != "xhttp" or stream.get("security") != "none":
                continue
            proxies = stream.get("externalProxy")
            if not isinstance(proxies, Sequence) or isinstance(proxies, (str, bytes)) or not proxies:
                continue
            proxy = proxies[0]
            if not isinstance(proxy, Mapping):
                continue
            dest = proxy.get("dest")
            proxy_remark = proxy.get("remark")
            proxy_port = proxy.get("port", 443)
            if (
                isinstance(dest, str) and dest.strip()
                and isinstance(proxy_remark, str) and proxy_remark.strip()
                and type(proxy_port) is int and 1 <= proxy_port <= 65535
            ):
                change = prepare_host(
                    api, item["id"], dest.strip(), proxy_port, xhttp=False, security="tls", remark=proxy_remark.strip(),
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
