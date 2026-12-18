"""Register direct nodes and synchronize their locally owned inbounds."""

import http.client
import json
import os
import re
import ssl
import stat
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from setup3ui.panel.api import PanelAPI, PanelResponseUnavailable

NODES = "panel/api/nodes"
CLIENTS = "panel/api/clients"
INBOUND_DELETE = "panel/api/inbounds/del"
STATUS = "panel/api/server/status"
INBOUNDS = "panel/api/inbounds/list"
SYNC_TIMEOUT = 60.0
NODE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


def validate_node_name(name: object, label: str) -> str:
    """Validate a direct node name shared across YAML and CLI commands."""
    if not isinstance(name, str) or not NODE_NAME.fullmatch(name):
        raise ValueError(f"{label}.name must be a node name of 1–64 letters, digits or ._-.")
    return name


def node_options(raw: Mapping[str, Any], label: str) -> dict[str, Any]:
    """Normalize connection and selection options shared by YAML and the CLI."""
    name = validate_node_name(raw.get("name"), label)
    url = raw.get("url")
    try:
        if not isinstance(url, str) or any(c.isspace() or not c.isprintable() for c in url):
            raise ValueError
        parsed = urlsplit(url)
        port = 443 if parsed.port is None else parsed.port
        route = parsed.path.rstrip("/")
        if (
            parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or not port or "?" in url or "#" in url or not re.fullmatch(r"(?:/[A-Za-z0-9_.~-]+)*", route)
            or set(route.split("/")) & {".", ".."}
        ):
            raise ValueError
        host = parsed.hostname
        authority = f"[{host}]" if ":" in host else host
    except ValueError:
        raise ValueError(f"{label}.url must be an HTTPS panel URL with a valid port and base path.") from None
    tags = raw.get("inbounds", "all")
    if tags == "all":
        tags = ["all"]
    if (
        not isinstance(tags, list) or not tags
        or not all(isinstance(tag, str) and tag and tag == tag.strip() and tag.isprintable() for tag in tags)
        or ("all" in tags and tags != ["all"])
    ):
        raise ValueError(f"{label}.inbounds must be all or a list of inbound tags.")
    path = raw.get("token_file")
    if not isinstance(path, str) or "\0" in path or not Path(path).is_absolute():
        raise ValueError(f"{label}.token_file must be an absolute path.")
    private = raw.get("allow_private_address", False)
    if type(private) is not bool:
        raise ValueError(f"{label}.allow_private_address must be true or false.")
    return {
        "name": name, "url": f"https://{authority}:{port}{route}/", "token_file": path,
        "inbounds": list(dict.fromkeys(tags)), "allow_private_address": private,
    }


def read_token(path: Path) -> str:
    """Read one bearer token from a private file, without logging its contents."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        metadata = os.fstat(file.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077:
            raise ValueError(f"Node token file {path} must be a regular file readable only by its owner.")
        contents = file.read(4097)
    token = contents.strip()
    if len(contents) > 4096 or not re.fullmatch(rb"[A-Za-z0-9._~+/-]+=*", token):
        raise ValueError(f"Node token file {path} must contain one bearer token.")
    return token.decode("ascii")


def _remote_call(url: str, token: str, endpoint: str) -> Any:
    parsed = urlsplit(url)
    connection = http.client.HTTPSConnection(parsed.hostname, parsed.port, timeout=8, context=ssl.create_default_context())
    try:
        connection.request("GET", parsed.path + endpoint, headers={
            "Authorization": f"Bearer {token}", "Accept": "application/json",
        })
        with connection.getresponse() as response:
            if response.status != 200:
                raise ValueError(f"Remote panel {url} returned HTTP {response.status} for {endpoint}.")
            data = response.read(32 * 1024 * 1024 + 1)
        if len(data) > 32 * 1024 * 1024:
            raise ValueError(f"Remote panel {url} returned an oversized response for {endpoint}.")
        envelope = json.loads(data)
    except (OSError, http.client.HTTPException, UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError(f"Could not read {endpoint} from remote panel {url}.") from None
    finally:
        connection.close()
    if not isinstance(envelope, dict) or envelope.get("success") is not True:
        raise ValueError(f"Remote panel {url} rejected {endpoint}.")
    return envelope.get("obj")


def _rows(data: object, label: str) -> list[dict[str, Any]]:
    if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
        raise ValueError(f"3x-ui did not return {label}.")
    return data


def _guid(data: object) -> str:
    if not isinstance(data, dict) or not isinstance(data.get("panelGuid"), str) or not data["panelGuid"]:
        raise ValueError("3x-ui did not report a panel GUID.")
    return data["panelGuid"]


def _selected_tags(data: object, requested: Sequence[str], name: str, guid: str) -> list[str]:
    known = set()
    for inbound in _rows(data, f"inbounds for {name}"):
        if inbound.get("nodeId") or inbound.get("originNodeGuid") not in (None, "", guid):
            continue
        tag = inbound.get("tag")
        if not isinstance(tag, str) or not tag or tag.strip() != tag or tag in known:
            raise ValueError(f"Node {name} returned a missing or duplicate local inbound tag.")
        known.add(tag)
    selected = known if requested == ["all"] else set(requested)
    if not selected:
        raise ValueError(f"Node {name} has no own inbounds to synchronize.")
    if missing := selected - known:
        raise ValueError(f"Selected tags must belong to the node's own inbounds. Missing on {name}: {', '.join(sorted(missing))}.")
    return sorted(selected)


def _node_rows(api: PanelAPI) -> list[dict[str, Any]]:
    return [row for row in _rows(api.call(f"{NODES}/list", sensitive=True), "nodes") if not row.get("transitive")]


def _endpoint(row: Mapping[str, Any]) -> tuple[object, ...]:
    return (
        row.get("scheme"), row.get("address"), row.get("port"), str(row.get("basePath") or "/").rstrip("/"),
    )


@dataclass(frozen=True)
class NodeUpdate:
    guid: str
    desired: dict[str, Any] = field(repr=False)
    existing: dict[str, Any] | None

    @property
    def name(self) -> str:
        return self.desired["name"]

    def matches(self, row: Mapping[str, Any]) -> bool:
        return (
            row.get("hasApiToken") is True
            and sorted(row.get("inboundTags") or []) == self.desired["inboundTags"]
            and all(row.get(key) == value for key, value in self.desired.items() if key not in {"apiToken", "inboundTags"})
        )

    def needs_write(self, api: PanelAPI) -> bool:
        if self.existing is None or not self.matches(self.existing):
            return True
        payload = {key: value for key, value in self.desired.items() if key != "apiToken"}
        result = api.call(f"{NODES}/test", payload | {
            "id": self.existing["id"], "outboundTag": self.existing.get("outboundTag", ""),
        }, sensitive=True)
        return not isinstance(result, dict) or result.get("status") != "online"

    def synced(self, api: PanelAPI) -> bool:
        matches = [row for row in _node_rows(api) if row.get("guid") == self.guid or row.get("name") == self.name]
        if len(matches) != 1:
            return False
        row, = matches
        if row.get("guid") != self.guid or row.get("status") != "online" or not self.matches(row):
            return False
        node_id = row["id"]
        tags = set(self.desired["inboundTags"])
        attached = [
            entry for entry in _rows(api.call(INBOUNDS, sensitive=True), "synced inbounds")
            if entry.get("nodeId") == node_id or entry.get("originNodeGuid") == self.guid
        ]
        for entry in attached:
            if entry.get("nodeId") != node_id or entry.get("originNodeGuid") not in (None, "", self.guid):
                return False
            tag = entry.get("tag", "")
            candidates = tags & {tag, tag.removeprefix(f"n{node_id}-")}
            if not candidates:
                return False
            tags.remove(tag if tag in candidates else candidates.pop())
        return not tags

    def write(self, api: PanelAPI, *, before_write: Callable[[], None] | None = None) -> None:
        if self.needs_write(api):
            body = self.desired.copy()
            endpoint = f"{NODES}/add"
            if self.existing is not None:
                endpoint = f"{NODES}/update/{self.existing['id']}"
                body.update(remark=self.existing.get("remark", ""), outboundTag=self.existing.get("outboundTag", ""))
            if before_write is not None:
                before_write()
            try:
                api.call(endpoint, body, sensitive=True, write=True)
            except PanelResponseUnavailable:
                # Read back the selection and identity before retrying a possibly committed write.
                pass

    def wait(self, api: PanelAPI) -> None:
        deadline = time.monotonic() + SYNC_TIMEOUT
        while not self.synced(api):
            if time.monotonic() >= deadline:
                raise ValueError(f"Node {self.name} did not confirm synchronization of its selected inbounds.")
            time.sleep(0.5)
        print(f"Node {self.name} is online and its selected inbounds are synchronized.")


def apply_nodes(
    api: PanelAPI, updates: Sequence[NodeUpdate], *, before_write: Callable[[], None] | None = None,
) -> None:
    for update in updates:
        update.write(api, before_write=before_write)
    for update in updates:
        update.wait(api)


def check_node_files(config: Mapping[str, Any]) -> None:
    for option in config.get("panel_nodes", ()):
        read_token(Path(option["token_file"]))


def prepare_nodes(api: PanelAPI, options: Sequence[Mapping[str, Any]]) -> list[NodeUpdate]:
    """Resolve and verify all requested node identities before writing any registration."""
    if not options:
        return []
    own_guid = _guid(api.call(STATUS, sensitive=True))
    existing = _node_rows(api)
    planned_guids = {own_guid}
    updates = []
    for option in options:
        name, url = option["name"], option["url"]
        token = read_token(Path(option["token_file"]))
        guid = _guid(_remote_call(url, token, STATUS))
        if guid in planned_guids:
            raise ValueError(f"Node {name} duplicates the central panel or another requested node GUID.")
        planned_guids.add(guid)
        parsed = urlsplit(url)
        body = {
            "name": name, "address": parsed.hostname, "port": parsed.port, "scheme": "https",
            "basePath": parsed.path, "apiToken": token, "enable": True, "tlsVerifyMode": "verify",
            "allowPrivateAddress": option["allow_private_address"], "inboundSyncMode": "selected",
            "inboundTags": _selected_tags(_remote_call(url, token, INBOUNDS), option["inbounds"], name, guid),
        }
        matches = [
            row for row in existing if row.get("guid") == guid or row.get("name", "").casefold() == name.casefold()
            or _endpoint(row) == _endpoint(body)
        ]
        row = matches[0] if matches else None
        if row and (
            len(matches) != 1 or row.get("name") != name
            or (row.get("guid") and row["guid"] != guid)
            or (not row.get("guid") and _endpoint(row) != _endpoint(body))
            or type(row.get("id")) is not int or row["id"] <= 0
        ):
            raise ValueError(
                f"Node {name} conflicts with an existing direct registration. "
                "Use 'setup-3x-ui node replace' to replace it."
            )
        if any(not entry.get("guid") and entry is not row for entry in existing):
            raise ValueError(f"Cannot verify the identity of all existing direct nodes before registering {name}.")
        updates.append(NodeUpdate(guid, body, row))
    return updates


def _find_direct_node(existing: Sequence[Mapping[str, Any]], name: str) -> dict[str, Any]:
    matches = [row for row in existing if str(row.get("name", "")).casefold() == name.casefold()]
    if not matches:
        raise ValueError(f"Direct node {name} is not registered on the panel.")
    if (
        len(matches) != 1 or matches[0].get("name") != name
        or type(matches[0].get("id")) is not int or matches[0]["id"] <= 0
    ):
        raise ValueError(f"Direct node {name} has an ambiguous or invalid registration on the panel.")
    return dict(matches[0])


def _node_inbounds(inbounds: Sequence[Mapping[str, Any]], node_id: int, guid: str | None) -> list[dict[str, Any]]:
    return [
        dict(entry) for entry in inbounds
        if entry.get("nodeId") == node_id or (guid and entry.get("originNodeGuid") == guid)
    ]


def _logical_tag(tag: str, node_id: int) -> str:
    return tag.removeprefix(f"n{node_id}-")


def _delete_node_and_inbounds(
    api: PanelAPI,
    node_id: int,
    name: str,
    guid: str | None,
    *,
    before_write: Callable[[], None] | None = None,
) -> None:
    if before_write is not None:
        before_write()
    try:
        api.call(f"{NODES}/setEnable/{node_id}", {"enable": False}, sensitive=True, write=True)
    except PanelResponseUnavailable:
        pass
    leftover = _node_inbounds(_rows(api.call(INBOUNDS, sensitive=True), "inbounds"), node_id, guid)
    if leftover:
        for entry in leftover:
            inbound_id = entry.get("id")
            if type(inbound_id) is not int or inbound_id <= 0:
                continue
            try:
                api.call(f"{INBOUND_DELETE}/{inbound_id}", {}, sensitive=True, write=True)
            except PanelResponseUnavailable:
                pass
        if _node_inbounds(_rows(api.call(INBOUNDS, sensitive=True), "inbounds"), node_id, guid):
            raise ValueError(f"3x-ui did not remove synced inbounds for node {name}.")
    try:
        api.call(f"{NODES}/del/{node_id}", {}, sensitive=True, write=True)
    except PanelResponseUnavailable:
        pass
    if any(row.get("id") == node_id for row in _node_rows(api)):
        raise ValueError(f"3x-ui did not remove node {name}.")


@dataclass(frozen=True)
class ClientSnapshot:
    tags: tuple[str, ...]
    client: dict[str, Any] = field(repr=False)


def _client_recreate_payload(row: Mapping[str, Any]) -> dict[str, Any]:
    payload: dict[str, Any] = {"email": row["email"], "enable": bool(row.get("enable", True))}
    uuid = row.get("uuid")
    if isinstance(uuid, str) and uuid:
        payload["id"] = uuid
    for key in (
        "subId", "flow", "password", "auth", "secret", "adTag", "security",
        "totalGB", "expiryTime", "limitIp", "limitHwid", "tgId", "comment",
        "group", "reset", "trafficReset", "trafficResetDay", "reverse",
    ):
        value = row.get(key)
        if value is not None:
            payload[key] = value
    return payload


def _snapshot_client_bindings(
    api: PanelAPI, old_inbounds: Sequence[Mapping[str, Any]], old_node_id: int,
) -> dict[str, ClientSnapshot]:
    id_to_tag = {
        entry["id"]: _logical_tag(entry["tag"], old_node_id)
        for entry in old_inbounds
        if type(entry.get("id")) is int and isinstance(entry.get("tag"), str) and entry["tag"]
    }
    if not id_to_tag:
        return {}
    bindings: dict[str, ClientSnapshot] = {}
    for row in _rows(api.call(f"{CLIENTS}/list", sensitive=True), "clients"):
        email = row.get("email")
        if not isinstance(email, str) or not email:
            continue
        tags = sorted({id_to_tag[iid] for iid in (row.get("inboundIds") or ()) if iid in id_to_tag})
        if tags:
            bindings[email] = ClientSnapshot(tuple(tags), _client_recreate_payload(row))
    return bindings


def _reattach_clients(
    api: PanelAPI,
    name: str,
    bindings: Mapping[str, ClientSnapshot],
    new_node_id: int,
    new_guid: str,
    *,
    before_write: Callable[[], None] | None = None,
) -> int:
    inbounds = _rows(api.call(INBOUNDS, sensitive=True), "synced inbounds")
    tag_to_id = {
        _logical_tag(entry["tag"], new_node_id): entry["id"]
        for entry in _node_inbounds(inbounds, new_node_id, new_guid)
        if type(entry.get("id")) is int and isinstance(entry.get("tag"), str) and entry["tag"]
    }
    clients = {
        row["email"]: row
        for row in _rows(api.call(f"{CLIENTS}/list", sensitive=True), "clients")
        if isinstance(row.get("email"), str)
    }
    reattached = 0
    for email, snapshot in sorted(bindings.items()):
        mapped_ids = [tag_to_id[tag] for tag in snapshot.tags if tag in tag_to_id]
        unmapped = [tag for tag in snapshot.tags if tag not in tag_to_id]
        if unmapped:
            print(f"Client {email}: unmapped inbound tags on node {name} skipped: {', '.join(unmapped)}.")
        if not mapped_ids:
            continue
        current = clients.get(email)
        wrote = False
        if current is not None:
            existing_ids = set(current.get("inboundIds") or ())
            missing = [iid for iid in mapped_ids if iid not in existing_ids]
            if missing:
                if before_write is not None:
                    before_write()
                wrote = True
                try:
                    api.call(
                        f"{CLIENTS}/{quote(email, safe='')}/attach",
                        {"inboundIds": missing},
                        sensitive=True,
                        write=True,
                    )
                except PanelResponseUnavailable:
                    pass
        else:
            if before_write is not None:
                before_write()
            wrote = True
            try:
                api.call(
                    f"{CLIENTS}/add",
                    {"client": snapshot.client, "inboundIds": mapped_ids},
                    sensitive=True,
                    write=True,
                )
            except PanelResponseUnavailable:
                pass
        if wrote:
            refreshed = {
                row["email"]: row
                for row in _rows(api.call(f"{CLIENTS}/list", sensitive=True), "clients")
                if isinstance(row.get("email"), str)
            }
            updated = refreshed.get(email)
            expected_id = snapshot.client.get("id")
            if (
                updated is None
                or (expected_id and updated.get("uuid") != expected_id)
                or not set(mapped_ids).issubset(updated.get("inboundIds") or ())
            ):
                raise ValueError(f"3x-ui did not confirm re-attached inbounds for client {email!r}.")
        reattached += 1
    if reattached:
        print(f"Re-attached {reattached} client(s) to node {name}.")
    return reattached


@dataclass(frozen=True)
class NodeRemoval:
    node_id: int
    name: str
    guid: str | None
    inbound_tags: tuple[str, ...]


def prepare_node_remove(api: PanelAPI, name: str) -> NodeRemoval:
    """Verify a direct node exists before removing it."""
    name = validate_node_name(name, "node")
    row = _find_direct_node(_node_rows(api), name)
    guid = row.get("guid") or None
    inbounds = _node_inbounds(_rows(api.call(INBOUNDS, sensitive=True), "inbounds"), row["id"], guid)
    tags = tuple(
        _logical_tag(entry["tag"], row["id"])
        for entry in inbounds
        if isinstance(entry.get("tag"), str) and entry["tag"]
    )
    return NodeRemoval(row["id"], name, guid, tags)


def apply_node_remove(
    api: PanelAPI, removal: NodeRemoval, *, before_write: Callable[[], None] | None = None,
) -> None:
    """Remove a direct node and any remaining synced inbounds."""
    _delete_node_and_inbounds(api, removal.node_id, removal.name, removal.guid, before_write=before_write)
    print(f"Node {removal.name} removed.")


@dataclass(frozen=True)
class NodeReplacement:
    name: str
    old_node_id: int
    old_guid: str | None
    new_guid: str
    desired: dict[str, Any] = field(repr=False)
    existing: dict[str, Any]
    in_place: bool
    client_bindings: dict[str, ClientSnapshot] = field(repr=False)
    reattach_clients: bool


def prepare_node_replace(
    api: PanelAPI, option: Mapping[str, Any], *, reattach_clients: bool = True,
) -> NodeReplacement:
    """Verify the target replacement node and snapshot client bindings before writing."""
    name = validate_node_name(option.get("name"), "node")
    url = option["url"]
    own_guid = _guid(api.call(STATUS, sensitive=True))
    existing = _node_rows(api)
    row = _find_direct_node(existing, name)
    token = read_token(Path(option["token_file"]))
    new_guid = _guid(_remote_call(url, token, STATUS))
    if new_guid == own_guid:
        raise ValueError(f"Node {name} duplicates the central panel GUID.")
    parsed = urlsplit(url)
    body = {
        "name": name, "address": parsed.hostname, "port": parsed.port, "scheme": "https",
        "basePath": parsed.path, "apiToken": token, "enable": True, "tlsVerifyMode": "verify",
        "allowPrivateAddress": option["allow_private_address"], "inboundSyncMode": "selected",
        "inboundTags": _selected_tags(_remote_call(url, token, INBOUNDS), option["inbounds"], name, new_guid),
    }
    for entry in existing:
        if entry.get("id") == row["id"]:
            continue
        if not entry.get("guid"):
            raise ValueError(f"Cannot verify the identity of all existing direct nodes before replacing {name}.")
        if entry.get("guid") == new_guid or _endpoint(entry) == _endpoint(body):
            raise ValueError(f"Node {name} conflicts with another direct registration.")
    old_guid = row.get("guid") or None
    in_place = old_guid == new_guid
    bindings: dict[str, ClientSnapshot] = {}
    if not in_place and reattach_clients:
        old_inbounds = _node_inbounds(_rows(api.call(INBOUNDS, sensitive=True), "inbounds"), row["id"], old_guid)
        bindings = _snapshot_client_bindings(api, old_inbounds, row["id"])
    return NodeReplacement(name, row["id"], old_guid, new_guid, body, row, in_place, bindings, reattach_clients)


def apply_node_replace(
    api: PanelAPI,
    replacement: NodeReplacement,
    *,
    before_write: Callable[[], None] | None = None,
    config: Mapping[str, Any] | None = None,
) -> None:
    """Replace or update a direct node, reconcile subscription hosts, and re-attach clients."""
    if replacement.in_place:
        update = NodeUpdate(replacement.new_guid, replacement.desired, replacement.existing)
        update.write(api, before_write=before_write)
        update.wait(api)
    else:
        _delete_node_and_inbounds(
            api, replacement.old_node_id, replacement.name, replacement.old_guid, before_write=before_write,
        )
        update = NodeUpdate(replacement.new_guid, replacement.desired, None)
        update.write(api, before_write=before_write)
        update.wait(api)
    if config and (config.get("subscription_hosts") or config.get("panel_nodes")):
        from setup3ui.panel.inbounds import write_host
        from setup3ui.panel.managed_inbounds import panel_host_changes

        for change in panel_host_changes(api, config, node_name=replacement.name):
            if before_write is not None:
                before_write()
            write_host(api, change)
    if not replacement.in_place and replacement.reattach_clients and replacement.client_bindings:
        matches = [
            row for row in _node_rows(api)
            if row.get("guid") == replacement.new_guid and row.get("name") == replacement.name
        ]
        if len(matches) != 1 or type(matches[0].get("id")) is not int:
            raise ValueError(f"Could not locate replaced node {replacement.name} to re-attach clients.")
        _reattach_clients(
            api, replacement.name, replacement.client_bindings, matches[0]["id"], replacement.new_guid,
            before_write=before_write,
        )
