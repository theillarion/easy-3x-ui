"""Resolve country flags for inbound remarks."""

import json
import re
import socket
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import quote
from urllib.request import urlopen

from setup3ui.host.files import atomic_write

COUNTRY_CACHE = "inbound-country.json"
PROVIDERS = (
    ("https://api.country.is/", "country"),
    ("https://ipwho.is/", "country_code"),
)


def _public_address(host: str) -> str | None:
    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return None
    addresses = {ip_address(record[4][0]) for record in records}
    public = sorted((address for address in addresses if address.is_global), key=lambda address: (-address.version, int(address)))
    return str(public[0]) if public else None


def _country(address: str) -> str | None:
    for service, key in PROVIDERS:
        try:
            with urlopen(service + quote(address, safe=":"), timeout=3) as response:
                data = json.loads(response.read(8192))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and data.get("ip") == address:
            code = data.get(key)
            if isinstance(code, str) and re.fullmatch(r"[A-Z]{2}", code):
                return code
    return None


def country_flag(host: str, directory: Path) -> str:
    """Look up the advertised address, retaining a same-address fallback."""
    address = _public_address(host)
    cache = directory / COUNTRY_CACHE
    entries: dict[str, str] = {}
    try:
        cached = json.loads(cache.read_text(encoding="utf-8"))
        if isinstance(cached, dict):
            if isinstance(cached.get("address"), str) and isinstance(cached.get("country"), str):
                entries[cached["address"]] = cached["country"]
            if isinstance(cached.get("entries"), dict):
                entries.update({k: v for k, v in cached["entries"].items() if isinstance(k, str) and isinstance(v, str)})
    except (OSError, ValueError):
        pass
    code = _country(address) if address else None
    if code and address:
        entries[address] = code
        payload = json.dumps({"address": address, "country": code, "entries": entries}).encode()
        try:
            if not cache.is_file() or cache.read_bytes() != payload:
                atomic_write(cache, payload, 0o600)
        except OSError:
            print("Could not save the inbound country cache.")
    elif address:
        code = entries.get(address)
    if not isinstance(code, str) or not re.fullmatch(r"[A-Z]{2}", code):
        print(f"Could not determine country for {host}. Using the globe flag.")
        return "🌐"
    return "".join(chr(0x1F1E6 + ord(letter) - ord("A")) for letter in code)
