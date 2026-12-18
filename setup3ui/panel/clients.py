"""Reconcile a VLESS client and export a selected managed endpoint."""

import json
import re
import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit
from uuid import uuid4

from setup3ui.host.files import atomic_write, check_root_owned_directory
from setup3ui.panel.api import PanelAPI, PanelResponseUnavailable
from setup3ui.panel.inbounds import default_reality_tag
from setup3ui.panel.managed_inbounds import read_inbounds
from setup3ui.panel.vless import vless_outbound

CLIENTS = "panel/api/clients"
VISION = "xtls-rprx-vision"
FLOW_CHOICES = (VISION, "none")
CLIENT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@+-]{0,63}")


def validate_selection(tags: Sequence[str]) -> None:
    if not tags or any(not tag.strip() or any(char in tag for char in "\0\r\n") for tag in tags):
        raise ValueError("Select at least one inbound tag.")
    if "all" in tags and len(tags) != 1:
        raise ValueError("Use all by itself when selecting inbounds.")


@dataclass(frozen=True)
class Export:
    path: Path
    tag: str
    address: str | None
    port: int
    network: str
    security: str
    server_names: tuple[str, ...] = ()
    short_ids: tuple[str, ...] = ()

    def render(self, api: PanelAPI, name: str, uuid: str) -> bytes:
        links = api.call(f"{CLIENTS}/links/{quote(name, safe='')}", sensitive=True)
        if not isinstance(links, list):
            raise ValueError("3x-ui did not return client links for outbound export.")
        matches = []
        for link in links:
            if not isinstance(link, str) or not link.startswith("vless://"):
                continue
            try:
                if self.address is not None and urlsplit(link).hostname != self.address:
                    continue
                outbound = vless_outbound(link)
            except ValueError:
                continue
            server = outbound["settings"]["vnext"][0]
            stream = outbound["streamSettings"]
            network = "tcp" if stream["network"] == "raw" else stream["network"]
            if (server["port"], network, stream["security"]) != (self.port, self.network, self.security):
                continue
            if self.security == "reality":
                # The panel picks a random SNI and short ID when generating links.
                reality = stream["realitySettings"]
                if reality["serverName"] in self.server_names:
                    reality["serverName"] = self.server_names[0]
                if reality["shortId"] in self.short_ids:
                    reality["shortId"] = self.short_ids[0]
            if server["users"][0]["id"] == uuid and outbound not in matches:
                matches.append(outbound)
        if len(matches) != 1:
            raise ValueError(f"Expected one public VLESS link for inbound {self.tag!r}, got {len(matches)}.")
        return (json.dumps({"tag": name} | matches[0], indent=2) + "\n").encode()


def _managed_exports(config: Mapping[str, Any], inbounds: Sequence[dict[str, Any]], path: Path) -> list[Export]:
    exports = []
    for field in ("reality", "direct_xhttp"):
        if not config[field]:
            continue
        xhttp = field == "direct_xhttp"
        caddy = config["https"] == "caddy"
        tag = config.get(f"{field}_tag", default_reality_tag(config, xhttp=xhttp))
        # A direct Certbot TCP listener uses the public host chosen by 3x-ui.
        address = config[f"{field}_address"] if xhttp or caddy else None
        port = config["direct_xhttp_port"] if xhttp else (443 if caddy else config["reality_port"])
        exports.append(Export(path, tag, address, port, "xhttp" if xhttp else "tcp", "reality"))
    for backend in config["cdn"]:
        for item in inbounds:
            if not item.get("nodeId") and item.get("protocol") == "vless" and item.get("port") == backend["port"]:
                exports.append(Export(path, item["tag"], backend["edge"], 443, "xhttp", "tls"))
    return exports


def _client(api: PanelAPI, name: str) -> dict[str, Any] | None:
    rows = api.call(f"{CLIENTS}/list", sensitive=True)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("3x-ui did not return its clients.")
    for row in rows:
        if str(row.get("email", "")).casefold() == name.casefold():
            if row["email"] != name or row.get("enable") is not True:
                raise ValueError(f"Client {name!r} already exists with different casing or is disabled.")
            if not isinstance(row.get("uuid"), str) or not row["uuid"]:
                raise ValueError(f"Client {name!r} does not have a VLESS identity.")
            return row
    return None


@dataclass(frozen=True)
class ClientUpdate:
    name: str
    inbound_ids: tuple[int, ...]
    client: dict[str, Any] | None
    export: Export | None
    flow: str | None
    xhttp_only: bool

    def _flow_changed(self, client: dict[str, Any]) -> bool:
        # 3x-ui omits Vision from its effective flow when every binding is XHTTP.
        if self.flow == VISION and self.xhttp_only and not client.get("flow"):
            return False
        return self.flow is not None and (client.get("flow") or "") != self.flow

    @property
    def missing(self) -> list[int]:
        attached = (self.client.get("inboundIds") or ()) if self.client else ()
        return [item for item in self.inbound_ids if item not in attached]

    def _export_content(self, api: PanelAPI, client: dict[str, Any]) -> bytes | None:
        if self.export is None:
            return None
        content = self.export.render(api, self.name, client["uuid"])
        path = self.export.path
        if not path.exists() or path.stat().st_mode & 0o777 != 0o600 or path.read_bytes() != content:
            return content
        return None

    def needs_update(self, api: PanelAPI) -> bool:
        return bool(self.missing or (self.client and (
            self._flow_changed(self.client)
            or self._export_content(api, self.client) is not None
        )))

    def apply(self, api: PanelAPI, *, before_write: Callable[[], None] | None = None) -> None:
        client = self.client
        missing = self.missing
        if missing:
            if client is None:
                uuid = str(uuid4())
                endpoint = f"{CLIENTS}/add"
                body = {
                    "inboundIds": missing,
                    "client": {"id": uuid, "email": self.name, "enable": True, "subId": secrets.token_hex(8),
                               "flow": VISION if self.flow is None else self.flow},
                }
            else:
                uuid = client["uuid"]
                endpoint = f"{CLIENTS}/{quote(self.name, safe='')}/attach"
                body = {"inboundIds": missing}
            if before_write is not None:
                before_write()
            try:
                api.call(endpoint, body, sensitive=True, write=True)
            except PanelResponseUnavailable:
                # The panel may have committed the change before the response timed out.
                pass
            client = _client(api, self.name)
            if (
                client is None or client["uuid"] != uuid
                or not set(self.inbound_ids).issubset(client.get("inboundIds") or ())
            ):
                raise ValueError(f"3x-ui did not confirm the requested inbounds for client {self.name!r}.")
        assert client is not None
        if self._flow_changed(client):
            uuid = client["uuid"]
            if before_write is not None and not missing:
                before_write()
            try:
                api.call(f"{CLIENTS}/bulkAdjust", {"emails": [self.name], "flow": self.flow or "none"},
                         sensitive=True, write=True)
            except PanelResponseUnavailable:
                pass
            client = _client(api, self.name)
            if client is None or client["uuid"] != uuid or self._flow_changed(client):
                raise ValueError(f"3x-ui did not confirm the requested flow for client {self.name!r}.")
        content = self._export_content(api, client)
        if content is not None:
            assert self.export is not None
            self.export.path.parent.mkdir(mode=0o700, exist_ok=True)
            atomic_write(self.export.path, content, 0o600)
        print(f"Client {self.name} is attached to {len(self.inbound_ids)} selected inbounds.")
        if self.export:
            print(f"Outbound file: {self.export.path}")


def prepare_client(
    api: PanelAPI, config: Mapping[str, Any], name: str, tags: Sequence[str],
    *, export_path: Path | None = None, export_tag: str | None = None, local: bool = False, flow: str | None = None,
) -> ClientUpdate:
    """Check all targets and export options before changing the client."""
    if not CLIENT_NAME.fullmatch(name):
        raise ValueError("Use a client name of 1–64 letters, digits or ._@+-.")
    validate_selection(tags)
    if flow is not None and flow not in FLOW_CHOICES:
        raise ValueError("Flow must be xtls-rprx-vision or none.")
    inbounds = read_inbounds(api)
    eligible = [
        item for item in inbounds if item.get("protocol") == "vless" and item.get("enable") is True
        and (not local or not item.get("nodeId"))
    ]
    selected = eligible
    if "all" not in tags:
        selected = []
        for tag in dict.fromkeys(tags):
            matches = [item for item in eligible if item.get("tag") == tag]
            if len(matches) != 1:
                raise ValueError(f"Expected one enabled VLESS inbound with tag {tag!r}, got {len(matches)}.")
            selected.append(matches[0])
    ids = tuple(item.get("id") for item in selected)
    if not ids or any(type(item) is not int or item <= 0 for item in ids):
        raise ValueError("No valid enabled VLESS inbounds were selected.")

    export = None
    if export_tag is not None and export_path is None:
        raise ValueError("--export-inbound requires --export-outbound.")
    if export_path is not None:
        if export_path.is_symlink() or export_path.exists() and not export_path.is_file():
            raise ValueError("Outbound export must target a regular file.")
        candidates = [
            candidate for candidate in _managed_exports(config, inbounds, export_path)
            if any(not item.get("nodeId") and item.get("tag") == candidate.tag for item in selected)
        ]
        if export_tag is not None:
            candidates = [candidate for candidate in candidates if candidate.tag == export_tag]
        elif not local and len(selected) != 1:
            raise ValueError("Select one export target with --export-inbound.")
        if not candidates or (not local or export_tag is not None) and len(candidates) != 1:
            raise ValueError("Select a configured local TCP REALITY, direct XHTTP or CDN inbound for export.")
        export = candidates[0]
        if export.security == "reality":
            inbound = next(item for item in selected if not item.get("nodeId") and item.get("tag") == export.tag)
            stream = inbound.get("streamSettings") or {}
            reality = stream.get("realitySettings") or {}
            export = replace(
                export, server_names=tuple(reality.get("serverNames") or ()), short_ids=tuple(reality.get("shortIds") or ()),
            )
    client = _client(api, name)
    bindings = set(ids).union((client or {}).get("inboundIds") or ())
    xhttp_ids = {
        item.get("id") for item in inbounds
        if (item.get("streamSettings") or {}).get("network") == "xhttp"
    }
    return ClientUpdate(name, ids, client, export, "" if flow == "none" else flow, bindings <= xhttp_ids)


def _has_service_client(config: Mapping[str, Any], field: str) -> bool:
    return bool(config.get(field) and (config["reality"] or config["direct_xhttp"] or config["cdn"]))


def has_exit_client(config: Mapping[str, Any]) -> bool:
    """Return whether the exit has a service client and a configured transport."""
    return _has_service_client(config, "exit_client")


def has_warp_exit_client(config: Mapping[str, Any]) -> bool:
    """Return whether the exit has a WARP service client and a configured transport."""
    return bool(config.get("warp")) and _has_service_client(config, "warp_exit_client")


def _prepare_service_client(
    api: PanelAPI, directory: Path, config: Mapping[str, Any], field: str,
) -> ClientUpdate:
    options = config[field]
    path = directory / "outbounds" / options["export_outbound"]
    if path.parent.exists() or path.parent.is_symlink():
        if path.parent.is_symlink():
            raise ValueError("The outbounds directory must not be a symlink.")
        check_root_owned_directory(path.parent)
    inbound = options["export_inbound"]
    return prepare_client(
        api, config, options["name"], options["inbounds"], export_path=path,
        export_tag=None if inbound == "auto" else inbound, local=True, flow=options.get("flow", VISION),
    )


def prepare_exit_client(api: PanelAPI, directory: Path, config: Mapping[str, Any]) -> ClientUpdate:
    """Plan a service client on local inbounds and an export under the installation."""
    return _prepare_service_client(api, directory, config, "exit_client")


def prepare_warp_exit_client(api: PanelAPI, directory: Path, config: Mapping[str, Any]) -> ClientUpdate:
    """Plan the WARP service client on local inbounds and export its outbound under the installation."""
    return _prepare_service_client(api, directory, config, "warp_exit_client")
