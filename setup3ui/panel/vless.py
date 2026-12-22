"""Convert client connection settings to Xray configuration."""

import json
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit


DEFAULT_REALITY_FINGERPRINT = "firefox"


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
    client = {"id": unquote(uri.username), "encryption": query.get("encryption", "none")}
    if query.get("flow"):
        client["flow"] = query["flow"]
    return {
        "protocol": "vless",
        "settings": {"vnext": [{"address": uri.hostname, "port": port, "users": [client]}]},
        "streamSettings": stream,
    }
