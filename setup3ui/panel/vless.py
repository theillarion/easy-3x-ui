"""Convert client connection settings to Xray configuration."""

import json
from collections.abc import Mapping
from copy import deepcopy
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit


DEFAULT_REALITY_FINGERPRINT = "firefox"
_NESTED_SERVER_KEYS = {
    "vless": "vnext",
    "vmess": "vnext",
    "trojan": "servers",
    "shadowsocks": "servers",
    "socks": "servers",
    "http": "servers",
}
_DEFAULT_MUX_CONCURRENCY = 8


def _first_object(value: Any) -> dict[str, Any] | None:
    if isinstance(value, list) and value and isinstance(value[0], dict):
        return value[0]
    return None


def _whole_int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    return 0


def _translate_mux(mux: Any) -> dict[str, Any] | None:
    if not isinstance(mux, dict) or mux.get("enabled") is not True:
        return None
    multiplex: dict[str, Any] = {}
    concurrency = _whole_int(mux.get("concurrency"))
    if concurrency == 0:
        concurrency = _DEFAULT_MUX_CONCURRENCY
    if concurrency > 0:
        multiplex["maxInnerConns"] = concurrency
    xudp = _whole_int(mux.get("xudpConcurrency"))
    if xudp > 0:
        multiplex["xudpMaxInnerConns"] = xudp
    if not multiplex:
        return None
    udp443 = mux.get("xudpProxyUDP443")
    if isinstance(udp443, str) and udp443:
        multiplex["xudpProxyUDP443"] = udp443
    return multiplex


def normalize_outbound(outbound: Mapping[str, Any]) -> dict[str, Any]:
    """Rewrite legacy nested server lists and mux into the Xray 26.12.22 flat shape."""
    updated = deepcopy(dict(outbound))
    protocol = str(updated.get("protocol") or "").lower()
    settings = updated.get("settings")
    nested_key = _NESTED_SERVER_KEYS.get(protocol)
    if nested_key is not None and isinstance(settings, dict):
        for key in [k for k in settings if k.lower() == nested_key]:
            nested_value = settings.pop(key)
            existing_address = settings.get("address")
            if not (isinstance(existing_address, str) and existing_address):
                server = _first_object(nested_value)
                if server is not None:
                    for server_key, server_value in server.items():
                        if server_key.lower() == "users":
                            user = _first_object(server_value)
                            if user is not None:
                                settings.update(user)
                        else:
                            settings[server_key] = server_value
    for key in [k for k in updated if k.lower() == "mux"]:
        mux_value = updated.pop(key)
        if (
            isinstance(settings, dict)
            and settings.get("multiplex") is None
            and protocol in {"vless", "vmess"}
        ):
            multiplex = _translate_mux(mux_value)
            if multiplex is not None:
                settings["multiplex"] = multiplex
    return updated


def vless_outbound(link: str) -> dict[str, Any]:
    """Convert a VLESS share link to an Xray outbound."""
    try:
        uri = urlsplit(link)
        port = uri.port
    except ValueError as exc:
        raise ValueError("Invalid server address.") from exc
    if not uri.hostname or not uri.username or port is None:
        raise ValueError("Missing server, port or client ID.")
    query = {key: values[0] for key, values in parse_qs(uri.query).items()}
    transport = query.get("type", "tcp")
    security = query.get("security", "none")
    if transport not in {"tcp", "raw", "xhttp", "ws", "grpc"} or security not in {"none", "tls", "reality"}:
        raise ValueError(f"Unsupported transport or TLS mode ({transport}, {security}).")
    stream: dict[str, Any] = {"network": transport, "security": security}
    if security == "reality":
        if not query.get("pbk") or not query.get("sni"):
            raise ValueError("Missing REALITY public key or SNI.")
        stream["realitySettings"] = {
            "fingerprint": query.get("fp", DEFAULT_REALITY_FINGERPRINT),
            "serverName": query["sni"],
            "password": query["pbk"],
            "shortId": query.get("sid", ""),
            "spiderX": query.get("spx", "/"),
        }
    elif security == "tls":
        stream["tlsSettings"] = {"serverName": query.get("sni", uri.hostname), "fingerprint": query.get("fp", "chrome")}
        if query.get("alpn"):
            stream["tlsSettings"]["alpn"] = query["alpn"].split(",")
    if transport == "xhttp":
        stream["xhttpSettings"] = {
            "host": query.get("host", ""),
            "path": query.get("path", "/"),
            "mode": query.get("mode", "auto"),
        }
        if query.get("extra"):
            extra = json.loads(query["extra"])
            if not isinstance(extra, dict):
                raise ValueError("Invalid XHTTP extra settings.")
            stream["xhttpSettings"]["extra"] = extra
    elif transport == "ws":
        stream["wsSettings"] = {"path": query.get("path", "/"), "host": query.get("host", "")}
    elif transport == "grpc":
        stream["grpcSettings"] = {
            "serviceName": query.get("serviceName", ""),
            "multiMode": query.get("mode") == "multi",
        }
    settings: dict[str, Any] = {
        "address": uri.hostname,
        "port": port,
        "id": unquote(uri.username),
        "encryption": query.get("encryption", "none"),
    }
    if query.get("flow"):
        settings["flow"] = query["flow"]
    return {
        "protocol": "vless",
        "settings": settings,
        "streamSettings": stream,
    }
