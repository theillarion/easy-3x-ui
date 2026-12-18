"""Manage Cloudflare WARP WireGuard outbound credentials and Xray config."""

import base64
import json
import os
import re
import stat
import subprocess
from collections.abc import Mapping
from copy import deepcopy
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Any

from setup3ui.deploy.managed import compose
from setup3ui.panel.api import PanelAPI

DEFAULT_WARP_ENDPOINT = "engage.cloudflareclient.com:2408"
WARP_TAG = "warp"
WARP_DATA = "panel/api/xray/warp/data"
WARP_REG = "panel/api/xray/warp/reg"
WARP_CONFIG = "panel/api/xray/warp/config"
WG_KEY_COMMAND = 'set -- /app/bin/xray-linux-*; exec "$1" wg'
DOMAIN = re.compile(
    r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
    re.ASCII | re.IGNORECASE,
)


def validate_warp_endpoint(value: object, label: str = "warp_endpoint") -> str:
    """Validate a host:port endpoint for WireGuard WARP peers."""
    if not isinstance(value, str) or ":" not in value or any(c.isspace() or not c.isprintable() for c in value):
        raise ValueError(f"{label} must be a host:port endpoint.")
    host, _, port_text = value.rpartition(":")
    if not port_text.isdecimal() or not 1 <= int(port_text) <= 65535:
        raise ValueError(f"{label} must use a valid port between 1 and 65535.")
    if host.startswith("[") and host.endswith("]"):
        try:
            normalized = f"[{ip_address(host[1:-1])}]"
        except ValueError as exc:
            raise ValueError(f"{label} must use a valid domain or IP address.") from exc
        return f"{normalized}:{int(port_text)}"
    try:
        normalized_ip = ip_address(host)
    except ValueError:
        if not DOMAIN.fullmatch(host):
            raise ValueError(f"{label} must use a valid domain or IP address.") from None
        return f"{host.lower()}:{int(port_text)}"
    if normalized_ip.version == 6:
        return f"[{normalized_ip}]:{int(port_text)}"
    return f"{normalized_ip}:{int(port_text)}"


def _valid_cidr_list(addresses: object, label: str) -> list[str]:
    if not isinstance(addresses, list) or not addresses:
        raise ValueError(f"{label} must contain at least one interface address.")
    normalized = []
    for item in addresses:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{label} contains an invalid interface address.")
        try:
            ip_network(item, strict=False)
        except ValueError as exc:
            raise ValueError(f"{label} contains an invalid CIDR address: {item}.") from exc
        normalized.append(item)
    return normalized


def normalize_warp_outbound(raw: Mapping[str, Any], endpoint: str, *, label: str = "WARP outbound") -> dict[str, Any]:
    """Validate and normalize a WireGuard WARP outbound for Xray."""
    if not isinstance(raw, Mapping) or raw.get("protocol") != "wireguard":
        raise ValueError(f"{label} must use protocol: wireguard.")
    settings = raw.get("settings")
    if not isinstance(settings, Mapping):
        raise ValueError(f"{label} must contain a settings object.")
    secret_key = settings.get("secretKey")
    if not isinstance(secret_key, str) or not secret_key.strip():
        raise ValueError(f"{label} must define settings.secretKey.")
    addresses = _valid_cidr_list(settings.get("address"), f"{label}.settings.address")
    peers_raw = settings.get("peers")
    if not isinstance(peers_raw, list) or not peers_raw or not all(isinstance(p, Mapping) for p in peers_raw):
        raise ValueError(f"{label} must define at least one WireGuard peer.")
    peers = []
    for peer in peers_raw:
        public_key = peer.get("publicKey")
        if not isinstance(public_key, str) or not public_key.strip():
            raise ValueError(f"{label} peer must define publicKey.")
        peer_copy = deepcopy(dict(peer))
        peer_endpoint = peer_copy.get("endpoint")
        peer_copy["endpoint"] = validate_warp_endpoint(peer_endpoint, f"{label}.peers.endpoint") if peer_endpoint else endpoint
        peers.append(peer_copy)
    normalized_settings = deepcopy(dict(settings))
    normalized_settings["address"] = addresses
    normalized_settings["peers"] = peers
    normalized_settings["noKernelTun"] = True
    if "mtu" not in normalized_settings:
        normalized_settings["mtu"] = 1280
    if "reserved" in normalized_settings and normalized_settings["reserved"] is not None:
        reserved = normalized_settings["reserved"]
        if (
            not isinstance(reserved, list)
            or len(reserved) != 3
            or any(type(item) is not int or not 0 <= item <= 255 for item in reserved)
        ):
            raise ValueError(f"{label}.settings.reserved must be a 3-byte integer list.")

    stream = deepcopy(dict(raw.get("streamSettings") or {})) if isinstance(raw.get("streamSettings"), Mapping) else {}
    sockopt = dict(stream.get("sockopt") or {}) if isinstance(stream.get("sockopt"), Mapping) else {}
    sockopt["domainStrategy"] = "ForceIPv4v6"
    stream["sockopt"] = sockopt
    return {
        "tag": WARP_TAG,
        "protocol": "wireguard",
        "targetStrategy": "ForceIPv4v6",
        "settings": normalized_settings,
        "streamSettings": stream,
    }


def read_warp_outbound_file(path: Path, endpoint: str) -> dict[str, Any]:
    """Read a private 0600 WireGuard JSON file without following symlinks."""
    label = "warp_outbound_file"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise ValueError(f"Could not open {label} {path}: {exc}.") from exc
    with os.fdopen(fd, "rb") as file:
        metadata = os.fstat(file.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077:
            raise ValueError(f"{label} {path} must be a regular file with permissions 0600.")
        raw_bytes = file.read(1_048_577)
    if len(raw_bytes) > 1_048_576:
        raise ValueError(f"{label} {path} is too large.")
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"{label} {path} must contain valid JSON.") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{label} {path} must contain a JSON object.")
    return normalize_warp_outbound(data, endpoint, label=label)


def generate_wg_keypair(directory: Path) -> tuple[str, str]:
    """Generate a WireGuard private/public keypair via the panel's Xray binary."""
    result = compose(
        directory, "exec", "-T", "panel", "/bin/sh", "-ec", WG_KEY_COMMAND,
        capture=True, timeout=15,
    )
    private = re.search(r"(?im)^PrivateKey:\s*([A-Za-z0-9+/=-]{43,44})\s*$", result.stdout)
    public = re.search(r"(?im)^Password \(PublicKey\):\s*([A-Za-z0-9+/=-]{43,44})\s*$", result.stdout)
    if not private or not public:
        raise ValueError("Xray did not return a usable WireGuard keypair.")
    return private.group(1), public.group(1)


def _decode_json_obj(value: object, label: str) -> dict[str, Any]:
    if isinstance(value, str):
        if not value.strip():
            return {}
        try:
            value = json.loads(value)
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"3x-ui returned invalid JSON for {label}.") from exc
    if not isinstance(value, dict):
        raise ValueError(f"3x-ui did not return an object for {label}.")
    return value


def _reserved_from_client_id(client_id: object) -> list[int]:
    if not isinstance(client_id, str) or not client_id:
        raise ValueError("WARP config did not include client_id.")
    try:
        decoded = base64.b64decode(client_id, validate=True)
    except ValueError as exc:
        raise ValueError("WARP client_id is not valid base64.") from exc
    if len(decoded) != 3:
        raise ValueError("WARP client_id must decode to 3 bytes.")
    return list(decoded)


def _outbound_from_warp_config(private_key: str, warp_config: Mapping[str, Any], endpoint: str) -> dict[str, Any]:
    nested = warp_config.get("config")
    if isinstance(nested, Mapping) and "interface" in nested:
        warp_config = nested
    interface = warp_config.get("interface")
    addresses = interface.get("addresses") if isinstance(interface, Mapping) else None
    if not isinstance(addresses, Mapping):
        raise ValueError("WARP config did not include interface addresses.")
    addr_list = []
    if isinstance(addresses.get("v4"), str) and addresses["v4"]:
        addr_list.append(f"{addresses['v4']}/32")
    if isinstance(addresses.get("v6"), str) and addresses["v6"]:
        addr_list.append(f"{addresses['v6']}/128")
    peers = warp_config.get("peers")
    if not isinstance(peers, list) or not peers or not isinstance(peers[0], Mapping):
        raise ValueError("WARP config did not include peer details.")
    peer = peers[0]
    public_key = peer.get("public_key")
    if not isinstance(public_key, str) or not public_key:
        raise ValueError("WARP config did not include peer public_key.")
    reserved = _reserved_from_client_id(warp_config.get("client_id"))
    raw = {
        "tag": WARP_TAG,
        "protocol": "wireguard",
        "settings": {
            "secretKey": private_key,
            "address": addr_list,
            "reserved": reserved,
            "peers": [{"publicKey": public_key, "endpoint": endpoint}],
            "mtu": 1280,
            "noKernelTun": True,
        },
    }
    return normalize_warp_outbound(raw, endpoint, label="WARP registration")


def provision_warp_outbound(
    api: PanelAPI,
    config: Mapping[str, Any],
    directory: Path,
    *,
    existing_template: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Load local WARP outbound file or register/reuse WARP credentials on the exit node."""
    endpoint = config.get("warp_endpoint", DEFAULT_WARP_ENDPOINT)
    if config.get("warp_outbound_file"):
        return read_warp_outbound_file(Path(config["warp_outbound_file"]), endpoint)

    if existing_template:
        for outbound in existing_template.get("outbounds", []):
            if isinstance(outbound, Mapping) and outbound.get("tag") == WARP_TAG and outbound.get("protocol") == "wireguard":
                try:
                    reused = deepcopy(dict(outbound))
                    for peer in (reused.get("settings") or {}).get("peers") or ():
                        if isinstance(peer, dict):
                            peer["endpoint"] = endpoint
                    return normalize_warp_outbound(reused, endpoint, label="existing WARP outbound")
                except ValueError:
                    pass

    try:
        raw_data = api.call(WARP_DATA, {}, form=True, sensitive=True)
        saved = _decode_json_obj(raw_data, WARP_DATA) if raw_data else {}
        private_key = saved.get("private_key")
        if isinstance(private_key, str) and private_key:
            warp_cfg = _decode_json_obj(api.call(WARP_CONFIG, {}, form=True, sensitive=True), WARP_CONFIG)
        else:
            private_key, public_key = generate_wg_keypair(directory)
            reg = _decode_json_obj(
                api.call(WARP_REG, {"privateKey": private_key, "publicKey": public_key}, form=True, sensitive=True, write=True),
                WARP_REG,
            )
            warp_cfg = reg.get("config")
            if not isinstance(warp_cfg, Mapping):
                raise ValueError("3x-ui did not return WARP registration config.")
        return _outbound_from_warp_config(private_key, warp_cfg, endpoint)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise ValueError(
            f"Could not auto-register Cloudflare WARP on this exit node ({exc}). "
            "Provide a pre-generated warp_outbound_file (e.g. via wgcf) or disable WARP with warp: false."
        ) from exc


def placeholder_warp_outbound(endpoint: str = DEFAULT_WARP_ENDPOINT) -> dict[str, Any]:
    """Return a synthetic WireGuard outbound for offline template preview."""
    return normalize_warp_outbound(
        {
            "tag": WARP_TAG,
            "protocol": "wireguard",
            "settings": {
                "secretKey": "placeholder-warp-secret-key",
                "address": ["172.16.0.2/32", "2606:4700:110:8a36::2/128"],
                "reserved": [0, 0, 0],
                "peers": [{"publicKey": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", "endpoint": endpoint}],
                "mtu": 1280,
                "noKernelTun": True,
            },
        },
        endpoint,
        label="WARP preview",
    )
