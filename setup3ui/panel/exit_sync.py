"""Fetch exit panel credentials and manage transit exit connections."""

import getpass
import http.client
import json
import re
import secrets
import socket
import ssl
from collections.abc import Callable, Mapping, Sequence
from copy import deepcopy
from http.cookies import SimpleCookie
from ipaddress import ip_address
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

from setup3ui.host.files import atomic_write
from setup3ui.panel.nodes import NODE_NAME, _remote_call, validate_node_name
from setup3ui.panel.pinned import (
    PINNED_LOCAL_TARGET_BASE_PORT,
    PINNED_TCP_BASE_PORT,
    PINNED_XHTTP_BASE_PORT,
    resolve_pinned_exits,
)
from setup3ui.panel.vless import DEFAULT_REALITY_FINGERPRINT

STAGED_EXITS_DIR = Path("/var/lib/setup-3x-ui/staged-exits")


def validate_exit_url(url: str, *, allow_private_address: bool = False) -> str:
    """Validate and normalize a remote exit panel HTTPS URL."""
    if not isinstance(url, str) or any(c.isspace() or not c.isprintable() for c in url):
        raise ValueError("Exit panel URL must be a valid HTTPS URL.")
    parsed = urlsplit(url)
    try:
        port = 443 if parsed.port is None else parsed.port
    except ValueError as exc:
        raise ValueError("Exit panel URL must have a valid port.") from exc
    route = parsed.path.rstrip("/")
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or not port
        or "?" in url
        or "#" in url
        or not re.fullmatch(r"(?:/[A-Za-z0-9_.~-]+)*", route)
        or set(route.split("/")) & {".", ".."}
    ):
        raise ValueError("Exit panel URL must be an HTTPS panel URL with a valid port and base path.")
    host = parsed.hostname
    if not allow_private_address:
        try:
            records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"Could not resolve exit panel host {host}: {exc}") from exc
        if not records or any(not ip_address(record[4][0]).is_global for record in records):
            raise ValueError(
                f"Exit panel host {host} resolves to a non-public address. "
                "Use --allow-private-address to allow private networks."
            )
    authority = f"[{host}]" if ":" in host else host
    return f"https://{authority}:{port}{route}/"


def _decode_json_field(value: object, label: str) -> dict[str, Any]:
    if isinstance(value, str):
        if not value.strip():
            return {}
        try:
            value = json.loads(value)
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"Remote exit panel returned invalid JSON for {label}.") from exc
    if not isinstance(value, Mapping):
        raise ValueError(f"Remote exit panel returned an invalid {label} object.")
    return dict(value)


def fetch_exit_inbounds_with_token(url: str, token: str) -> list[dict[str, Any]]:
    """Fetch inbound definitions from a remote exit panel using a Bearer node-sync token."""
    items = _remote_call(url, token, "panel/api/inbounds/list")
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise ValueError(f"Remote exit panel {url} did not return its inbounds.")
    return items


def _remote_session_request(
    connection: http.client.HTTPSConnection,
    method: str,
    path: str,
    cookies: SimpleCookie,
    body: dict[str, Any] | None = None,
    *,
    csrf_token: str | None = None,
    as_json: bool = False,
) -> tuple[dict[str, Any], SimpleCookie]:
    headers = {"Accept": "application/json", "X-Requested-With": "XMLHttpRequest"}
    if cookies:
        headers["Cookie"] = "; ".join(cookie.OutputString(attrs=[]) for cookie in cookies.values())
    if csrf_token:
        headers["X-CSRF-Token"] = csrf_token
    if body is None:
        data = None
    elif as_json:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    else:
        data = urlencode(body).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    connection.request(method, path, data, headers)
    with connection.getresponse() as response:
        if response.status != 200:
            raise ValueError(f"Remote panel returned HTTP {response.status} for {path}.")
        raw = response.read(32 * 1024 * 1024 + 1)
        if len(raw) > 32 * 1024 * 1024:
            raise ValueError(f"Remote panel returned an oversized response for {path}.")
        for key, value in response.getheaders():
            if key.lower() == "set-cookie":
                cookies.load(value)
    envelope = json.loads(raw)
    if not isinstance(envelope, dict) or envelope.get("success") is not True:
        raise ValueError(str(envelope.get("msg") or f"Remote panel rejected {path}."))
    return envelope, cookies


def _remote_login_session(
    connection: http.client.HTTPSConnection,
    base_path: str,
    username: str,
    password: str,
    *,
    two_factor_code: str = "",
    prompt_2fa: Callable[[], str] | None = None,
) -> SimpleCookie:
    cookies = SimpleCookie()
    csrf_resp, cookies = _remote_session_request(connection, "GET", f"{base_path}csrf-token", cookies)
    csrf = csrf_resp.get("obj") if isinstance(csrf_resp.get("obj"), str) else None
    two_factor, cookies = _remote_session_request(
        connection, "POST", f"{base_path}getTwoFactorEnable", cookies, {}, csrf_token=csrf,
    )
    code = two_factor_code.strip()
    if two_factor.get("obj") is True and not code:
        if prompt_2fa is None:
            raise ValueError(
                "Remote panel requires a 2FA code; run in a terminal without --non-interactive."
            )
        code = prompt_2fa().strip()
        if not code:
            raise ValueError("Remote panel requires a 2FA code.")
    login_body = {"username": username, "password": password}
    if code:
        login_body["twoFactorCode"] = code
    _, cookies = _remote_session_request(
        connection, "POST", f"{base_path}login", cookies, login_body, csrf_token=csrf,
    )
    return cookies


def fetch_exit_inbounds_with_login(
    url: str,
    username: str,
    password: str,
    *,
    two_factor_code: str = "",
    prompt_2fa: Callable[[], str] | None = None,
) -> list[dict[str, Any]]:
    """Authenticate to a remote exit panel via username/password/2FA and read its inbounds."""
    parsed = urlsplit(url)
    base_path = parsed.path if parsed.path.endswith("/") else f"{parsed.path}/"
    connection = http.client.HTTPSConnection(
        parsed.hostname,
        parsed.port,
        timeout=10,
        context=ssl.create_default_context(),
    )
    try:
        cookies = _remote_login_session(
            connection, base_path, username, password,
            two_factor_code=two_factor_code, prompt_2fa=prompt_2fa,
        )
        inbounds_resp, _ = _remote_session_request(
            connection, "GET", f"{base_path}panel/api/inbounds/list", cookies,
        )
    except (OSError, http.client.HTTPException, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"Could not connect to remote exit panel {url}: {exc}") from exc
    finally:
        connection.close()
    items = inbounds_resp.get("obj")
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise ValueError(f"Remote exit panel {url} did not return its inbounds.")
    return items


def _find_exit_tcp_inbound(inbounds: Sequence[Mapping[str, Any]]) -> Mapping[str, Any]:
    tcp_reality = []
    for item in inbounds:
        if item.get("protocol") != "vless":
            continue
        stream = _decode_json_field(item.get("streamSettings"), "streamSettings")
        if stream.get("network") in {"tcp", "raw"} and stream.get("security") == "reality":
            tcp_reality.append(item)
    for item in tcp_reality:
        if item.get("tag") == "in-8444-tcp":
            return item
    for item in tcp_reality:
        if item.get("port") == 8444:
            return item
    if len(tcp_reality) == 1:
        return tcp_reality[0]
    raise ValueError("Could not find a TCP REALITY inbound on the remote exit panel.")


def _build_exit_outbound(
    tag: str,
    client: Mapping[str, Any],
    address: str,
    port: int,
    server_name: str,
    public_key: str,
    short_id: str,
    fingerprint: str,
) -> dict[str, Any]:
    user_id = client.get("id")
    if not isinstance(user_id, str) or not user_id.strip():
        raise ValueError(f"Exit service client {tag} is missing a UUID.")
    user: dict[str, Any] = {"id": user_id.strip(), "encryption": "none"}
    flow = client.get("flow")
    if isinstance(flow, str) and flow:
        user["flow"] = flow
    return {
        "tag": tag,
        "protocol": "vless",
        "settings": {"vnext": [{"address": address, "port": port, "users": [user]}]},
        "streamSettings": {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "serverName": server_name,
                "fingerprint": fingerprint,
                "publicKey": public_key,
                "shortId": short_id,
                "spiderX": "/",
            },
        },
    }


def extract_exit_outbounds(
    inbounds: Sequence[Mapping[str, Any]], *, fallback_host: str,
) -> tuple[str, dict[str, Any], dict[str, Any] | None]:
    """Build transit and optional WARP outbounds from a remote exit panel's inbounds."""
    inbound = _find_exit_tcp_inbound(inbounds)
    settings = _decode_json_field(inbound.get("settings"), "settings")
    stream = _decode_json_field(inbound.get("streamSettings"), "streamSettings")
    reality = stream.get("realitySettings")
    if not isinstance(reality, Mapping):
        raise ValueError("Exit inbound is missing realitySettings.")
    reality_settings = reality.get("settings")
    if not isinstance(reality_settings, Mapping) or not isinstance(reality_settings.get("publicKey"), str):
        raise ValueError("Exit inbound is missing REALITY publicKey.")
    public_key = reality_settings["publicKey"].strip()
    if not public_key:
        raise ValueError("Exit inbound is missing REALITY publicKey.")
    server_names = reality.get("serverNames")
    if not isinstance(server_names, Sequence) or isinstance(server_names, (str, bytes)) or not server_names:
        raise ValueError("Exit inbound is missing REALITY serverNames.")
    server_name = str(server_names[0]).strip()
    short_ids = reality.get("shortIds")
    short_id = (
        str(short_ids[0])
        if isinstance(short_ids, Sequence) and not isinstance(short_ids, (str, bytes)) and short_ids
        else ""
    )
    fingerprint = str(reality_settings.get("fingerprint") or DEFAULT_REALITY_FINGERPRINT)

    address = fallback_host[7:] if fallback_host.startswith("master.") else fallback_host
    port = 443
    proxies = stream.get("externalProxy")
    if isinstance(proxies, Sequence) and not isinstance(proxies, (str, bytes)) and proxies:
        first = proxies[0]
        if isinstance(first, Mapping):
            if isinstance(first.get("dest"), str) and first["dest"].strip():
                address = first["dest"].strip()
            if type(first.get("port")) is int and 1 <= first["port"] <= 65535:
                port = first["port"]

    clients = settings.get("clients")
    if not isinstance(clients, Sequence) or isinstance(clients, (str, bytes)):
        raise ValueError("Exit inbound is missing service clients.")
    transit_client = None
    warp_client = None
    for client in clients:
        if not isinstance(client, Mapping):
            continue
        email = client.get("email")
        if not isinstance(email, str) or not email.strip():
            continue
        name = email.strip()
        if (name.startswith("transit-") or name == "ru1-transit") and transit_client is None:
            transit_client = client
        elif (name.startswith("warp-") or name == "ru1-warp") and warp_client is None:
            warp_client = client
    if transit_client is None:
        raise ValueError("Exit panel has no transit service client (transit-*).")

    transit_tag = str(transit_client["email"]).strip()
    if transit_tag.startswith("transit-") and len(transit_tag) > len("transit-"):
        slug = transit_tag[len("transit-"):].lower()
    else:
        slug = address.split(".", 1)[0].lower()
    slug = re.sub(r"[^a-z0-9-]+", "-", slug).strip("-")[:56].rstrip("-") or "exit"

    transit_ob = _build_exit_outbound(
        transit_tag, transit_client, address, port, server_name, public_key, short_id, fingerprint,
    )
    warp_ob = None
    if warp_client is not None:
        warp_tag = str(warp_client["email"]).strip()
        warp_ob = _build_exit_outbound(
            warp_tag, warp_client, address, port, server_name, public_key, short_id, fingerprint,
        )
    return slug, transit_ob, warp_ob


def write_exit_outbounds(
    outbounds_dir: Path, transit_ob: Mapping[str, Any], warp_ob: Mapping[str, Any] | None,
) -> tuple[Path, Path | None]:
    """Write transit and optional WARP outbound JSON files with 0600 permissions."""
    outbounds_dir.mkdir(parents=True, exist_ok=True)
    outbounds_dir.chmod(0o700)
    transit_path = outbounds_dir / f"{transit_ob['tag']}.json"
    atomic_write(transit_path, (json.dumps(transit_ob, indent=2) + "\n").encode(), 0o600)
    warp_path: Path | None = None
    if warp_ob is not None:
        warp_path = outbounds_dir / f"{warp_ob['tag']}.json"
        atomic_write(warp_path, (json.dumps(warp_ob, indent=2) + "\n").encode(), 0o600)
    return transit_path, warp_path


def _read_outbound_tag_and_address(path_str: str) -> tuple[str | None, str | None]:
    try:
        data = json.loads(Path(path_str).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, None
    if not isinstance(data, Mapping):
        return None, None
    tag = data.get("tag") if isinstance(data.get("tag"), str) else None
    vnext = (data.get("settings") or {}).get("vnext") if isinstance(data.get("settings"), Mapping) else None
    addr = None
    if isinstance(vnext, list) and vnext and isinstance(vnext[0], Mapping):
        raw_addr = vnext[0].get("address")
        if isinstance(raw_addr, str) and raw_addr.strip():
            addr = raw_addr.strip()
    return tag, addr


def list_transit_exits(config: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return configured exit nodes on a transit installation."""
    transit = config.get("transit") or {}
    outbound_files = list(transit.get("outbound_files") or ())
    warp_files = list(transit.get("warp_outbound_files") or ())
    pinned_by_file = {item.outbound_file: item for item in resolve_pinned_exits(config, strict=False)}

    warp_by_slug: dict[str, tuple[str, str]] = {}
    for wpath in warp_files:
        wtag, _ = _read_outbound_tag_and_address(wpath)
        if wtag and wtag.startswith("warp-"):
            warp_by_slug[wtag[len("warp-"):].lower()] = (wtag, wpath)
        elif wtag:
            warp_by_slug[Path(wpath).stem.lower()] = (wtag, wpath)

    entries: list[dict[str, Any]] = []
    for path_str in outbound_files:
        pinned = pinned_by_file.get(path_str)
        tag, addr = _read_outbound_tag_and_address(path_str)
        if pinned is not None:
            slug = pinned.slug
            tag = tag or pinned.outbound_tag
            addr = addr or pinned.exit_address
        else:
            stem = Path(path_str).stem
            slug = tag[len("transit-"):].lower() if tag and tag.startswith("transit-") else stem
        warp_info = warp_by_slug.get(slug.lower())
        entries.append({
            "slug": slug,
            "address": addr or "",
            "outbound_tag": tag or "",
            "outbound_file": path_str,
            "warp_tag": warp_info[0] if warp_info else "",
            "warp_file": warp_info[1] if warp_info else "",
            "tcp_port": pinned.tcp_backend_port if pinned else None,
            "xhttp_port": pinned.xhttp_backend_port if pinned else None,
        })
    return entries


def resolve_exit_target(config: Mapping[str, Any], query: str) -> dict[str, Any]:
    """Find one configured exit by slug, domain/address, or outbound tag."""
    needle = query.strip().casefold()
    if not needle:
        raise ValueError("Specify an exit name, domain, or outbound tag.")
    exits = list_transit_exits(config)
    matches = [
        item for item in exits
        if needle in {
            item["slug"].casefold(),
            item["address"].casefold(),
            item["outbound_tag"].casefold(),
        }
    ]
    if not matches:
        raise ValueError(f"Exit {query!r} is not configured on this transit node.")
    if len(matches) > 1:
        raise ValueError(f"Exit {query!r} matches multiple entries; use its exact slug or outbound tag.")
    return matches[0]


def preserve_pinned_ports(current: Mapping[str, Any], desired: dict[str, Any]) -> dict[str, Any]:
    """Pin existing backend/local target ports for remaining exits so ports do not shift."""
    current_by_tag = {item.outbound_tag: item for item in resolve_pinned_exits(current, strict=False)}
    if not current_by_tag:
        return desired
    existing_overrides = {
        item["exit"]: dict(item)
        for item in desired.get("pinned_exits") or ()
        if isinstance(item, Mapping) and isinstance(item.get("exit"), str)
    }
    remaining_files = list((desired.get("transit") or {}).get("outbound_files") or ())
    updated_overrides: list[dict[str, Any]] = []
    seen: set[str] = set()
    for path_str in remaining_files:
        tag, _ = _read_outbound_tag_and_address(path_str)
        if not tag or tag not in current_by_tag:
            continue
        prev = current_by_tag[tag]
        entry = existing_overrides.get(tag, {"exit": tag})
        if prev.tcp_backend_port is not None:
            entry.setdefault("tcp_backend_port", prev.tcp_backend_port)
        if prev.xhttp_backend_port is not None:
            entry.setdefault("xhttp_backend_port", prev.xhttp_backend_port)
        entry.setdefault("local_target_port", prev.local_target_port)
        updated_overrides.append(entry)
        seen.add(tag)
    for tag, entry in existing_overrides.items():
        if tag not in seen:
            updated_overrides.append(entry)
    if updated_overrides:
        desired["pinned_exits"] = updated_overrides
    else:
        desired.pop("pinned_exits", None)
    return desired


def allocate_pinned_ports(
    current: Mapping[str, Any], desired: dict[str, Any], new_outbound_tag: str,
) -> dict[str, Any]:
    """Preserve existing exit ports and assign non-conflicting ports for a newly added exit."""
    desired = preserve_pinned_ports(current, desired)
    if not desired.get("pinned_exits_enabled"):
        return desired
    current_pinned = resolve_pinned_exits(current, strict=False)
    used_tcp = {item.tcp_backend_port for item in current_pinned if item.tcp_backend_port is not None}
    used_xhttp = {item.xhttp_backend_port for item in current_pinned if item.xhttp_backend_port is not None}
    used_local = {item.local_target_port for item in current_pinned}

    overrides = [
        dict(item)
        for item in desired.get("pinned_exits") or ()
        if isinstance(item, Mapping) and item.get("exit") != new_outbound_tag
    ]
    new_entry: dict[str, Any] = {"exit": new_outbound_tag}

    local_port = PINNED_LOCAL_TARGET_BASE_PORT
    while local_port in used_local:
        local_port += 1
    new_entry["local_target_port"] = local_port

    if desired.get("reality"):
        tcp_port = PINNED_TCP_BASE_PORT
        while tcp_port in used_tcp or tcp_port in used_xhttp:
            tcp_port += 2
        new_entry["tcp_backend_port"] = tcp_port

    if desired.get("direct_xhttp"):
        xhttp_port = PINNED_XHTTP_BASE_PORT
        while xhttp_port in used_xhttp or xhttp_port in used_tcp:
            xhttp_port += 2
        new_entry["xhttp_backend_port"] = xhttp_port

    overrides.append(new_entry)
    desired["pinned_exits"] = overrides
    return desired


def fetch_exit_outbounds_interactive(
    url: str,
    *,
    token_file: Path | None = None,
    auth_file: Path | None = None,
    read_token_fn: Callable[[Path], str],
    read_yaml_fn: Callable[[Path], object],
    interactive: bool,
) -> tuple[str, dict[str, Any], dict[str, Any] | None]:
    """Authenticate to a remote exit panel (via token or login/2FA) and extract its outbounds."""
    if token_file and auth_file:
        raise ValueError("Pass either --token-file or --auth-file, not both.")
    parsed = urlsplit(url)
    fallback_host = parsed.hostname or ""
    if token_file:
        inbounds = fetch_exit_inbounds_with_token(url, read_token_fn(token_file))
        return extract_exit_outbounds(inbounds, fallback_host=fallback_host)
    if auth_file:
        raw_auth = read_yaml_fn(auth_file)
        if not isinstance(raw_auth, Mapping):
            raise ValueError("Exit authentication YAML must be a mapping.")
        username = raw_auth.get("admin_username")
        password = raw_auth.get("admin_password")
        if not isinstance(username, str) or not username or not isinstance(password, str) or not password:
            raise ValueError("Exit authentication YAML must include admin_username and admin_password.")
        code = str(raw_auth.get("two_factor_code") or "")
        prompt_2fa = (lambda: getpass.getpass("Exit panel 2FA code: ")) if interactive else None
        inbounds = fetch_exit_inbounds_with_login(
            url, username, password, two_factor_code=code, prompt_2fa=prompt_2fa,
        )
        return extract_exit_outbounds(inbounds, fallback_host=fallback_host)
    if not interactive:
        raise ValueError("Pass --token-file or --auth-file when running non-interactively.")
    token = getpass.getpass("Exit Node API token (leave empty to use panel login): ").strip()
    if token:
        inbounds = fetch_exit_inbounds_with_token(url, token)
        return extract_exit_outbounds(inbounds, fallback_host=fallback_host)
    username = input("Exit panel username: ").strip()
    password = getpass.getpass("Exit panel password: ")
    if not username or not password:
        raise ValueError("Exit panel username and password are required.")
    inbounds = fetch_exit_inbounds_with_login(
        url, username, password, prompt_2fa=lambda: getpass.getpass("Exit panel 2FA code: "),
    )
    return extract_exit_outbounds(inbounds, fallback_host=fallback_host)


def derive_node_name_from_url(url: str) -> str:
    """Derive a default node name from a remote panel URL hostname."""
    host = (urlsplit(url).hostname or "").strip(".")
    for prefix in ("master.", "panel.", "node.", "gateway."):
        if host.lower().startswith(prefix):
            host = host[len(prefix):]
            break
    candidate = host.split(".", 1)[0]
    if candidate and NODE_NAME.fullmatch(candidate):
        return candidate
    raise ValueError("Could not derive a node name from URL; specify --name.")


def mint_remote_node_token_with_login(
    url: str,
    username: str,
    password: str,
    *,
    two_factor_code: str = "",
    prompt_2fa: Callable[[], str] | None = None,
) -> str:
    """Authenticate to a remote 3x-ui panel via login/2FA and create a node-sync API token."""
    parsed = urlsplit(url)
    base_path = parsed.path if parsed.path.endswith("/") else f"{parsed.path}/"
    connection = http.client.HTTPSConnection(
        parsed.hostname,
        parsed.port,
        timeout=10,
        context=ssl.create_default_context(),
    )
    try:
        cookies = _remote_login_session(
            connection, base_path, username, password,
            two_factor_code=two_factor_code, prompt_2fa=prompt_2fa,
        )
        csrf_resp, cookies = _remote_session_request(connection, "GET", f"{base_path}csrf-token", cookies)
        csrf = csrf_resp.get("obj") if isinstance(csrf_resp.get("obj"), str) else None
        created, _ = _remote_session_request(
            connection,
            "POST",
            f"{base_path}panel/api/setting/apiTokens/create",
            cookies,
            {"name": f"panel-sync-{secrets.token_hex(4)}", "scope": "node-sync"},
            csrf_token=csrf,
            as_json=True,
        )
    except (OSError, http.client.HTTPException, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"Could not connect to remote node panel {url}: {exc}") from exc
    finally:
        connection.close()
    obj = created.get("obj")
    token = obj.get("token") if isinstance(obj, Mapping) else None
    if not isinstance(token, str) or not token.strip():
        raise ValueError(f"Remote node panel {url} did not return a created node-sync token.")
    return token.strip()


def resolve_remote_node_token(
    url: str,
    *,
    token_file: Path | None = None,
    auth_file: Path | None = None,
    interactive: bool,
    read_token_fn: Callable[[Path], str],
    read_yaml_fn: Callable[[Path], object],
) -> tuple[str, bool]:
    """Resolve a remote node-sync token from --token-file, --auth-file, or interactive prompts."""
    if token_file and auth_file:
        raise ValueError("Pass either --token-file or --auth-file, not both.")
    if token_file:
        return read_token_fn(token_file), True
    if auth_file:
        raw_auth = read_yaml_fn(auth_file)
        if not isinstance(raw_auth, Mapping):
            raise ValueError("Node authentication YAML must be a mapping.")
        username = raw_auth.get("admin_username")
        password = raw_auth.get("admin_password")
        if not isinstance(username, str) or not username or not isinstance(password, str) or not password:
            raise ValueError("Node authentication YAML must include admin_username and admin_password.")
        code = str(raw_auth.get("two_factor_code") or "")
        prompt_2fa = (lambda: getpass.getpass("Remote panel 2FA code: ")) if interactive else None
        token = mint_remote_node_token_with_login(
            url, username, password, two_factor_code=code, prompt_2fa=prompt_2fa,
        )
        return token, False
    if not interactive:
        raise ValueError("Pass --token-file or --auth-file when running non-interactively.")
    entered = getpass.getpass("Node API token (leave empty to use panel login): ").strip()
    if entered:
        return entered, False
    username = input("Remote panel username: ").strip()
    password = getpass.getpass("Remote panel password: ")
    if not username or not password:
        raise ValueError("Remote panel username and password are required.")
    token = mint_remote_node_token_with_login(
        url, username, password, prompt_2fa=lambda: getpass.getpass("Remote panel 2FA code: "),
    )
    return token, False


def save_node_token_file(directory: Path, name: str, token: str) -> Path:
    """Persist a node-sync bearer token under <install_dir>/tokens/<name>.token with 0600 mode."""
    safe_name = validate_node_name(name, "node")
    tokens_dir = directory / "tokens"
    tokens_dir.mkdir(mode=0o700, exist_ok=True)
    tokens_dir.chmod(0o700)
    target = tokens_dir / f"{safe_name}.token"
    atomic_write(target, f"{token.strip()}\n".encode("utf-8"), 0o600)
    return target
