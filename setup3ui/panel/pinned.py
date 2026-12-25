"""Resolve per-exit pinned transit inbounds, subdomains, and loopback ports."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path
from typing import Any

PINNED_TCP_BASE_PORT = 8450
PINNED_XHTTP_BASE_PORT = 8451
PINNED_LOCAL_TARGET_BASE_PORT = 9450
DEFAULT_PINNED_REMARK = "#FLAG TRANSIT сервер"
DEFAULT_PINNED_FAILBACK_REMARK = "#FLAG TRANSIT FAILBACK сервер"
PINNED_OVERRIDE_FIELDS = {
    "exit",
    "slug",
    "domain",
    "remark",
    "failback_remark",
    "tcp_backend_port",
    "xhttp_backend_port",
    "local_target_port",
    "tcp_tag",
    "xhttp_tag",
    "enabled",
    "failback_enabled",
    "exclude_from_sub",
    "failback_exclude_from_sub",
}
SLUG_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


@dataclass(frozen=True)
class PinnedExit:
    """Resolved per-exit listener, SNI domain, and remark configuration on transit."""

    outbound_tag: str
    outbound_file: str
    exit_address: str | None
    slug: str
    domain: str
    local_target_port: int
    tcp_backend_port: int | None
    xhttp_backend_port: int | None
    tcp_tag: str | None
    xhttp_tag: str | None
    tcp_remark: str
    xhttp_remark: str
    tcp_enabled: bool
    xhttp_enabled: bool
    tcp_exclude_from_sub: bool = False
    xhttp_exclude_from_sub: bool = False

    @property
    def inbound_tags(self) -> tuple[str, ...]:
        """Return configured local inbound tags routed to this exit outbound."""
        return tuple(tag for tag in (self.tcp_tag, self.xhttp_tag) if tag is not None)


def extract_outbound_address(outbound: Mapping[str, Any]) -> str | None:
    """Extract the remote server hostname or IP from an Xray outbound object."""
    settings = outbound.get("settings")
    if not isinstance(settings, Mapping):
        return None
    flat_address = settings.get("address")
    if isinstance(flat_address, str) and flat_address.strip():
        return flat_address.strip()
    for key in ("vnext", "servers"):
        entries = settings.get(key)
        if isinstance(entries, Sequence) and not isinstance(entries, (str, bytes)) and entries:
            first = entries[0]
            if isinstance(first, Mapping):
                address = first.get("address")
                if isinstance(address, str) and address.strip():
                    return address.strip()
    return None


def _non_empty_line(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or any(char in value for char in "\0\r\n"):
        raise ValueError(f"{label} must be a non-empty string.")
    return value


def _is_ip_address(value: str) -> bool:
    try:
        ip_address(value)
    except ValueError:
        return False
    return True


def _derive_slug(outbound_tag: str, exit_address: str | None, fallback_stem: str) -> str:
    from setup3ui.config import DOMAIN

    if exit_address and not _is_ip_address(exit_address) and DOMAIN.fullmatch(exit_address):
        candidate = exit_address.split(".", 1)[0].lower()
    else:
        source = outbound_tag or fallback_stem
        candidate = re.sub(r"[^a-z0-9-]+", "-", source.lower()).strip("-")[:63].rstrip("-")
    if not SLUG_RE.fullmatch(candidate):
        raise ValueError(f"Could not derive a valid DNS slug for exit {outbound_tag!r}.")
    return candidate


def validate_pinned_overrides(raw: object, *, force: bool = False) -> list[dict[str, Any]]:
    """Validate optional per-exit overrides in transit.pinned_exits."""
    from setup3ui.config import _clean_fields, _hostname

    if not isinstance(raw, list):
        raise ValueError("pinned_exits must be a list of mappings.")
    seen_exits: set[str] = set()
    overrides: list[dict[str, Any]] = []
    for index, entry in enumerate(raw):
        label = f"pinned_exits[{index}]"
        if not isinstance(entry, dict):
            raise ValueError(f"{label} must be a mapping.")
        item = _clean_fields(entry, PINNED_OVERRIDE_FIELDS, label, force)
        exit_tag = _non_empty_line(item.get("exit"), f"{label}.exit")
        if exit_tag in seen_exits:
            raise ValueError(f"{label}.exit duplicates {exit_tag!r}.")
        seen_exits.add(exit_tag)
        item["exit"] = exit_tag
        if "slug" in item:
            slug = item["slug"]
            if not isinstance(slug, str) or not SLUG_RE.fullmatch(slug.lower()):
                raise ValueError(f"{label}.slug must be a valid DNS label.")
            item["slug"] = slug.lower()
        if "domain" in item:
            item["domain"] = _hostname(item["domain"], f"{label}.domain")
        for field in ("remark", "failback_remark", "tcp_tag", "xhttp_tag"):
            if field in item:
                value = _non_empty_line(item[field], f"{label}.{field}")
                if field in ("tcp_tag", "xhttp_tag") and value == "api":
                    raise ValueError(f"{label}.{field} cannot use the reserved API tag.")
                item[field] = value
        for field in ("tcp_backend_port", "xhttp_backend_port", "local_target_port"):
            if field in item:
                port = item[field]
                if type(port) is not int or not 1 <= port <= 65535:
                    raise ValueError(f"{label}.{field} must be a port between 1 and 65535.")
        for field in ("enabled", "failback_enabled", "exclude_from_sub", "failback_exclude_from_sub"):
            if field in item and type(item[field]) is not bool:
                raise ValueError(f"{label}.{field} must be true or false.")
        overrides.append(item)
    return overrides


def _read_outbound_file(path: Path, index: int, *, strict: bool) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        if strict:
            raise ValueError(f"Could not read transit.outbound_files[{index}].") from None
        return None
    if not isinstance(data, dict) or not isinstance(data.get("tag"), str) or not data["tag"].strip():
        if strict:
            raise ValueError(f"transit.outbound_files[{index}] must define an outbound with a tag.")
        return None
    return data


def resolve_pinned_exits(
    config: Mapping[str, Any],
    *,
    outbounds: Sequence[Mapping[str, Any]] | None = None,
    strict: bool = False,
) -> list[PinnedExit]:
    """Resolve pinned exit routes from transit.outbound_files and optional overrides."""
    from setup3ui.config import has_pinned_exits, is_local_reality

    if not has_pinned_exits(config):
        return []
    files = config["transit"]["outbound_files"]
    if outbounds is not None and len(outbounds) != len(files):
        raise ValueError("Transit outbound count does not match transit.outbound_files.")
    overrides = {item["exit"]: item for item in config.get("pinned_exits") or ()}
    reserved = {
        config.get("domain"),
        config.get("panel_domain"),
        config.get("subscription_domain"),
        config.get("warp_domain"),
        *(backend["origin"] for backend in config.get("cdn", ())),
    }
    if not is_local_reality(config):
        reserved.update(config.get("reality_sni", ()))
    reserved.discard(None)

    resolved: list[PinnedExit] = []
    seen_slugs: set[str] = set()
    seen_domains: set[str] = set()
    all_tags_known = True

    for index, path_str in enumerate(files):
        path = Path(path_str)
        if outbounds is not None:
            outbound: Mapping[str, Any] | None = outbounds[index]
        else:
            outbound = _read_outbound_file(path, index, strict=strict)
        if outbound is None:
            all_tags_known = False
            outbound_tag = path.stem or f"exit-{index + 1}"
            exit_address = None
        else:
            outbound_tag = str(outbound["tag"])
            exit_address = extract_outbound_address(outbound)
        override = overrides.get(outbound_tag, {})
        slug = override.get("slug") or _derive_slug(outbound_tag, exit_address, path.stem)
        if slug in seen_slugs:
            raise ValueError(f"Duplicate pinned exit slug {slug!r}. Set unique pinned_exits[].slug values.")
        seen_slugs.add(slug)

        if "domain" in override:
            domain = override["domain"]
        elif "domain" in config:
            domain = f"{slug}.{config['domain']}"
        else:
            raise ValueError("pinned_exits_enabled requires domain.")
        if domain in reserved:
            raise ValueError(
                f"Pinned exit domain {domain} conflicts with domain, panel_domain, subscription_domain, "
                "warp_domain, reality_sni, or a CDN origin domain."
            )
        if domain in seen_domains:
            raise ValueError(f"Duplicate pinned exit domain {domain}.")
        seen_domains.add(domain)

        local_target_port = override.get("local_target_port", PINNED_LOCAL_TARGET_BASE_PORT + index)
        tcp_backend_port = (
            override.get("tcp_backend_port", PINNED_TCP_BASE_PORT + 2 * index) if config.get("reality") else None
        )
        xhttp_backend_port = (
            override.get("xhttp_backend_port", PINNED_XHTTP_BASE_PORT + 2 * index)
            if config.get("direct_xhttp")
            else None
        )
        tcp_tag = (
            override.get("tcp_tag") or f"in-{tcp_backend_port}-tcp-{slug}"
            if tcp_backend_port is not None
            else None
        )
        xhttp_tag = (
            override.get("xhttp_tag") or f"in-{xhttp_backend_port}-xhttp-{slug}"
            if xhttp_backend_port is not None
            else None
        )
        resolved.append(
            PinnedExit(
                outbound_tag=outbound_tag,
                outbound_file=path_str,
                exit_address=exit_address,
                slug=slug,
                domain=domain,
                local_target_port=local_target_port,
                tcp_backend_port=tcp_backend_port,
                xhttp_backend_port=xhttp_backend_port,
                tcp_tag=tcp_tag,
                xhttp_tag=xhttp_tag,
                tcp_remark=override.get("remark", DEFAULT_PINNED_REMARK),
                xhttp_remark=override.get("failback_remark", DEFAULT_PINNED_FAILBACK_REMARK),
                tcp_enabled=bool(override.get("enabled", True)),
                xhttp_enabled=bool(override.get("failback_enabled", config.get("pinned_exits_failback_enabled", False))),
                tcp_exclude_from_sub=bool(override.get("exclude_from_sub", False)),
                xhttp_exclude_from_sub=bool(
                    override.get(
                        "failback_exclude_from_sub",
                        config.get("pinned_exits_failback_exclude_from_sub", False),
                    )
                ),
            )
        )

    if all_tags_known and overrides:
        known_tags = {item.outbound_tag for item in resolved}
        unknown = sorted(set(overrides) - known_tags)
        if unknown:
            raise ValueError(f"pinned_exits references unknown transit outbound(s): {', '.join(unknown)}.")

    return resolved
