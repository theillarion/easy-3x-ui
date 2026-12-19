"""Helpers for managing CDN XHTTP backends on an installed node."""

from collections.abc import Mapping
from copy import deepcopy
from typing import Any, TypedDict

from setup3ui.config import port_plan, validate_config
from setup3ui.panel.inbounds import build_cdn_inbound

__all__ = [
    "CdnBackendView",
    "allocate_cdn_port",
    "build_added_cdn_config",
    "build_removed_cdn_config",
    "list_cdns",
    "resolve_cdn_target",
    "validate_cdn_role",
]


class CdnBackendView(TypedDict):
    """Normalized view of one configured CDN backend."""

    provider: str
    edge: str
    origin: str
    port: int
    path: str
    tag: str
    remark: str


def validate_cdn_role(config: Mapping[str, Any]) -> None:
    """Reject roles or HTTPS modes that do not support Caddy CDN backends."""
    if config.get("role") == "panel":
        raise ValueError("The panel role does not support CDN backends.")
    if config.get("https") != "caddy":
        raise ValueError("Managing CDN backends requires https: caddy.")


def allocate_cdn_port(config: Mapping[str, Any]) -> int:
    """Choose the lowest free local port starting at 8080."""
    used = set(port_plan(config).values())
    for port in range(8080, 65536):
        if port not in used:
            return port
    raise ValueError("No free TCP port in 8080..65535 is available for a CDN backend.")


def list_cdns(config: Mapping[str, Any]) -> list[CdnBackendView]:
    """Return configured CDN backends with resolved tags and remarks."""
    items: list[CdnBackendView] = []
    for backend in config.get("cdn") or ():
        inbound = build_cdn_inbound(backend, config)
        items.append(
            {
                "provider": backend["provider"],
                "edge": backend["edge"],
                "origin": backend["origin"],
                "port": backend["port"],
                "path": backend["path"],
                "tag": inbound["tag"],
                "remark": inbound["remark"],
            }
        )
    return items


def resolve_cdn_target(
    config: Mapping[str, Any],
    *,
    edge: str | None = None,
    port: int | None = None,
) -> CdnBackendView:
    """Find one configured CDN backend by edge domain and/or local port."""
    items = list_cdns(config)
    if not items:
        raise ValueError("No CDN backends are configured on this installation.")
    if edge is None and port is None:
        raise ValueError("Specify --edge or --port to select a CDN backend.")
    matches = items
    if port is not None:
        matches = [item for item in matches if item["port"] == port]
    if edge is not None:
        target_edge = edge.strip().casefold()
        matches = [item for item in matches if item["edge"].casefold() == target_edge]
    if not matches:
        criteria = ", ".join(
            part
            for part in (f"edge={edge}" if edge is not None else "", f"port={port}" if port is not None else "")
            if part
        )
        raise ValueError(f"CDN backend not found ({criteria}).")
    if len(matches) > 1:
        raise ValueError(f"Multiple CDN backends match {edge!r}; specify --port.")
    return matches[0]


def build_added_cdn_config(
    current: Mapping[str, Any],
    *,
    provider: str,
    edge: str,
    origin: str,
    path: str,
    port: int,
    remark: str | None = None,
) -> dict[str, Any]:
    """Return a validated copy of ``current`` with one CDN backend appended."""
    entry: dict[str, Any] = {
        "provider": provider,
        "edge": edge,
        "origin": origin,
        "port": port,
        "path": path,
    }
    if remark is not None:
        entry["remark"] = remark
    desired = deepcopy(dict(current))
    desired["cdn"] = [*desired.get("cdn", ()), entry]
    return validate_config(desired)


def build_removed_cdn_config(current: Mapping[str, Any], port: int) -> dict[str, Any]:
    """Return a validated copy of ``current`` without the CDN backend on ``port``."""
    desired = deepcopy(dict(current))
    desired["cdn"] = [item for item in desired.get("cdn", ()) if item["port"] != port]
    return validate_config(desired)
