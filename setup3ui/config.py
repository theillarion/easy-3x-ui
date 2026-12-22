"""Load and validate the installer YAML configuration."""

from __future__ import annotations

import os
import re
import secrets
import sys
from collections.abc import Hashable, Iterable, Mapping
from ipaddress import IPv4Network, ip_network
from pathlib import Path
from typing import TYPE_CHECKING, Any

from setup3ui import ASSETS

if TYPE_CHECKING:
    from yaml.nodes import MappingNode


DEFAULTS = {
    "https": "certbot",
    "install_dir": "/opt/3x-ui",
    "panel_port": 2053,
    "subscription_port": 2096,
    "reality": False,
    "reality_exclude_from_sub": False,
    "direct_xhttp": False,
    "direct_xhttp_enabled": True,
    "direct_xhttp_exclude_from_sub": False,
    "reality_port": 443,
    "reality_backend_port": 8444,
    "direct_xhttp_port": 8443,
    "direct_xhttp_path": "/",
}
NFTGUARD_DEFAULTS = {
    "enabled": True,
    "dry_run": False,
    "enable_vk_output": False,
    "allow_cidrs": "",
    "allow_cidrs6": "",
}
OPTIONAL_FIELDS = {
    "role",
    "xui_settings_file",
    "transit",
    "exit_client",
    "routing_file",
    "dns_file",
    "nftguard",
    "domain",
    "panel_domain",
    "subscription_domain",
    "email",
    "origin_domain",
    "docker_user",
    "cdn",
    "admin_username",
    "admin_password",
    "reality_sni_mode",
    "reality_local_target_port",
    "reality_sni",
    "reality_address",
    "reality_target",
    "reality_tag",
    "reality_exclude_from_sub",
    "direct_xhttp_tag",
    "inbound_templates",
    "reality_remark",
    "direct_xhttp_remark",
    "direct_xhttp_address",
    "direct_xhttp_enabled",
    "direct_xhttp_exclude_from_sub",
    "direct_xhttp_backend_port",
    "pinned_exits_enabled",
    "pinned_exits_failback_enabled",
    "pinned_exits_failback_exclude_from_sub",
    "pinned_exits",
    "subscription_hosts",
    "panel_nodes",
    "warp",
    "warp_outbound_file",
    "warp_endpoint",
    "warp_exit_client",
    "warp_inbound",
    "warp_domain",
    "warp_backend_port",
    "warp_local_target_port",
    "warp_remark",
    "warp_tag",
    "warp_address",
}
ROLES = ("none", "panel", "transit", "exit")
REALITY_SNI_MODES = ("local", "external")
DEFAULT_LOCAL_TARGET_PORT = 9443
DEFAULT_DIRECT_XHTTP_BACKEND_PORT = 8446
DEFAULT_WARP_BACKEND_PORT = 8445
DEFAULT_WARP_LOCAL_TARGET_PORT = 9444
DEFAULT_WARP_REMARK = "🇪🇺 AUTO WARP сервер"
TRANSIT_FIELDS = {"allow_pending_exits", "outbound_files", "warp_outbound_files"}
CDN_PROVIDERS = ("selectel", "yandex", "timeweb", "vk", "beget")
INBOUND_TEMPLATES = {"reality", "direct_xhttp", *CDN_PROVIDERS}


def format_cdn_providers() -> str:
    """Format supported CDN provider names for prompts and error messages."""
    if len(CDN_PROVIDERS) == 1:
        return CDN_PROVIDERS[0]
    return ", ".join(CDN_PROVIDERS[:-1]) + f" or {CDN_PROVIDERS[-1]}"
CDN_FIELDS = {"provider", "edge", "path", "port", "remark", "origin", "tag"}
AUTH_FIELDS = {"admin_username", "admin_password"}
RUN_FIELDS = {"action", "backup_file", "confirm"}
SNI_RUN_FIELDS = {
    "reality_sni_auto", "reality_sni_scan", "reality_sni_scan_cidr",
    "reality_sni_scan_timeout",
}
XHTTP_EXAMPLE = "/media/hls/9636f214/index.m3u8"
DOMAIN = re.compile(
    r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
    re.ASCII | re.IGNORECASE,
)


def _load_yaml(path: Path) -> object:
    try:
        import yaml
    except ModuleNotFoundError as exc:
        if exc.name != "yaml":
            raise
        raise ValueError("Install python3-yaml to read config files.") from exc

    class ConfigLoader(yaml.SafeLoader):
        def construct_mapping(self, node: MappingNode, deep: bool = False) -> dict[Hashable, Any]:
            seen: set[str] = set()
            for key_node, _ in node.value:
                key = self.construct_object(key_node, deep=deep)
                line = key_node.start_mark.line + 1
                if not isinstance(key, str):
                    raise ValueError(f"Expected a field name at line {line}.")
                if key in seen:
                    raise ValueError(f"Duplicate field {key!r} at line {line}.")
                seen.add(key)
            return super().construct_mapping(node, deep=deep)

    try:
        return yaml.load(path.read_text(encoding="utf-8"), Loader=ConfigLoader)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        location = f" at line {mark.line + 1}" if mark else ""
        raise ValueError(f"Invalid YAML{location}.") from None


def read_config_yaml(path: Path) -> object:
    """Load installer YAML and resolve paths relative to their declaration."""
    raw = _load_yaml(path)
    if isinstance(raw, dict) and "xui_settings_file" in raw:
        value = raw["xui_settings_file"]
        if not isinstance(value, str) or not value.strip() or "\0" in value:
            raise ValueError(f"{path}: xui_settings_file must be a non-empty path.")
        raw["xui_settings_file"] = os.path.abspath(path.parent / value)
    return raw


def read_config(
    path: Path, force: bool, *, installed: bool = False, restoring: bool = False,
) -> dict[str, Any]:
    """Load setup YAML and preserve the service selection of older installations."""
    raw = read_config_yaml(path)
    if installed and isinstance(raw, dict):
        raw.setdefault("nftguard", {"enabled": False})
        if raw.get("role") == "exit":
            raw.setdefault("reality_exclude_from_sub", False)
            raw.setdefault("direct_xhttp_enabled", True)
            raw.setdefault("direct_xhttp_exclude_from_sub", False)
        if raw.get("role") == "transit":
            raw.setdefault("pinned_exits_enabled", False)
            raw.setdefault("pinned_exits_failback_exclude_from_sub", False)
    return validate_config(raw, force, restoring=installed or restoring)


def merge_config(base: Mapping[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    """Overlay mappings recursively, replacing lists and scalar values."""
    result = dict(base)
    for key, value in override.items():
        previous = result.get(key)
        result[key] = merge_config(previous, value) if isinstance(previous, dict) and isinstance(value, dict) else value
    return result


def role_asset_root(directory: Path) -> Path:
    """Use the saved profiles on an installed node and the package elsewhere."""
    return directory if (directory / "config.yml").is_file() else ASSETS


def role_profile(role: str, root: Path) -> dict[str, Any]:
    """Read a role's defaults from the selected asset directory."""
    if role == "none":
        return {}
    path = root / "roles" / f"{role}.yml"
    data = _load_yaml(path)
    if not isinstance(data, dict):
        raise ValueError(f"Role profile {path} must be a mapping.")
    return data


def role_defaults(role: str, directory: Path) -> dict[str, Any]:
    """Load profile values while leaving inherited asset references implicit."""
    profile = role_profile(role, role_asset_root(directory))
    if role in {"transit", "exit"}:
        bundled = role_profile(role, ASSETS)
        fields = [
            "reality_remark",
            "reality_exclude_from_sub",
            "direct_xhttp_remark",
            "direct_xhttp_enabled",
            "direct_xhttp_exclude_from_sub",
        ]
        if role == "transit":
            fields.extend([
                "pinned_exits_enabled",
                "pinned_exits_failback_enabled",
                "pinned_exits_failback_exclude_from_sub",
            ])
        if role == "exit":
            fields.extend(["exit_client", "warp", "warp_endpoint", "warp_exit_client"])
        profile = {key: bundled[key] for key in fields if key in bundled} | profile
    return {key: value for key, value in profile.items() if key not in {"routing_file", "dns_file"}}


def validate_config(
    raw: object, force: bool = False, *, pending_sni: bool = False, restoring: bool = False,
) -> dict[str, Any]:
    """Apply defaults and validate the loaded configuration."""
    if not isinstance(raw, dict):
        raise ValueError("The YAML config must be a mapping.")
    _, backup, _ = _run_options(raw)
    source = {key: value for key, value in raw.items() if key not in RUN_FIELDS}
    explicit = _clean_fields(
        source, DEFAULTS.keys() | OPTIONAL_FIELDS | SNI_RUN_FIELDS, "config", force,
    )
    role = explicit.get("role", "none")
    if role not in ROLES:
        raise ValueError("role must be none, panel, transit, or exit.")
    directory = explicit.get("install_dir", DEFAULTS["install_dir"])
    if not isinstance(directory, str) or not Path(directory).is_absolute():
        raise ValueError("install_dir must be an absolute path.")
    config = merge_config(DEFAULTS | {"role": role}, merge_config(role_defaults(role, Path(directory)), explicit))
    config.setdefault("cdn", [])
    config["nftguard"] = _nftguard_options(config.get("nftguard", {}), force)
    if config["https"] not in ("certbot", "caddy"):
        raise ValueError("https must be certbot or caddy.")
    if "docker_user" in config:
        user = config["docker_user"]
        validate_docker_user(user)
    for field in AUTH_FIELDS | {
        "reality_tag", "direct_xhttp_tag", "reality_remark", "direct_xhttp_remark", "warp_tag", "warp_remark",
    }:
        if field in config:
            value = config[field]
            if not isinstance(value, str) or not value.strip() or any(c in value for c in "\0\r\n"):
                raise ValueError(f"{field} must be a non-empty string.")
    for field in (
        "reality", "direct_xhttp", "direct_xhttp_enabled",
        "reality_exclude_from_sub", "direct_xhttp_exclude_from_sub",
    ):
        if type(config[field]) is not bool:
            raise ValueError(f"{field} must be true or false.")
    if "xui_settings_file" in config:
        _absolute_file(config["xui_settings_file"], "xui_settings_file")
    if "inbound_templates" in config:
        templates = config["inbound_templates"]
        if not isinstance(templates, dict):
            raise ValueError("inbound_templates must be a mapping.")
        templates = _clean_fields(templates, INBOUND_TEMPLATES, "inbound_templates", force)
        for name, path in templates.items():
            if not isinstance(path, str) or "\0" in path or not Path(path).is_absolute():
                raise ValueError(f"inbound_templates.{name} must be an absolute path.")
        config["inbound_templates"] = templates
    if "domain" in config:
        domain = _hostname(config["domain"], "domain")
        config["domain"] = domain
        config.setdefault("panel_domain", f"master.{domain}")
        config.setdefault("subscription_domain", f"gateway.{domain}")
        config.setdefault("origin_domain", f"node.{domain}")
    for field in ("panel_domain", "subscription_domain"):
        config[field] = _hostname(config.get(field), field)
    if config["panel_domain"] == config["subscription_domain"]:
        raise ValueError("Panel and subscription domains must be different.")
    validate_email(config.get("email"))
    if not isinstance(config["cdn"], list):
        raise ValueError("cdn must be a list.")
    if config["cdn"] and config["https"] != "caddy":
        raise ValueError("CDN backends require Caddy.")
    config["cdn"] = _read_cdns(config, force)
    _validate_role(config, force, restoring=restoring or backup is not None, explicit=explicit)
    _validate_reality_sni_mode(config, explicit, restoring=restoring or backup is not None)
    if not is_local_reality(config):
        _validate_sni_options(config)
        names = config.get("reality_sni", ["www.cloudflare.com"])
        if not isinstance(names, list) or not names:
            raise ValueError("reality_sni must be a non-empty list of domain names.")
        sni_names = list(dict.fromkeys(_hostname(name, "reality_sni") for name in names))
        config["reality_sni"] = sni_names
        if not pending_sni and config.get("reality_sni_auto") is not True and config["https"] == "caddy" and config["reality"]:
            web_names = {config["panel_domain"], config["subscription_domain"]}
            web_names.update(backend["origin"] for backend in config["cdn"])
            if role == "transit" and "domain" in config:
                web_names.add(config["domain"])
            if web_names.intersection(sni_names):
                raise ValueError("REALITY SNI names must differ from the Caddy site names.")
            if has_warp_inbound(config) and config["warp_domain"] in sni_names:
                raise ValueError("warp_domain must differ from reality_sni.")
            if role == "transit":
                from setup3ui.panel.pinned import resolve_pinned_exits

                for pinned in resolve_pinned_exits(config, strict=False):
                    if pinned.domain in sni_names:
                        raise ValueError("Pinned exit domains must differ from reality_sni.")
        if "reality_target" in config:
            target = config["reality_target"]
            if not isinstance(target, str) or ":" not in target:
                raise ValueError("reality_target must be a domain and port.")
            host, _, port = target.rpartition(":")
            if not port.isdecimal() or not 1 <= int(port) <= 65535:
                raise ValueError("reality_target must use a valid port.")
            config["reality_target"] = f"{_hostname(host, 'reality_target')}:{port}"
    path = config["direct_xhttp_path"]
    config["direct_xhttp_path"] = xhttp_path(path, "direct_xhttp_path", allow_root=True)
    if config["reality"] and config["https"] == "caddy":
        config["reality_address"] = _hostname(config.get("reality_address", config.get("domain")), "reality_address")
    if config["direct_xhttp"] or "direct_xhttp_address" in config:
        address = config.get("direct_xhttp_address", config.get("reality_address") or config.get("domain"))
        config["direct_xhttp_address"] = _hostname(address or config["panel_domain"], "direct_xhttp_address")
    if has_warp_inbound(config):
        address = config.get("warp_address", config.get("reality_address") or config.get("domain"))
        config["warp_address"] = _hostname(address, "warp_address")
    if "subscription_hosts" in config:
        config["subscription_hosts"] = _subscription_hosts(config, force)
    if "panel_nodes" in config:
        config["panel_nodes"] = _panel_nodes(config, force)
    if role == "transit":
        from setup3ui.panel.pinned import resolve_pinned_exits

        resolve_pinned_exits(config, strict=False)
    port_plan(config)
    return config


def has_caddy_xhttp_l4(config: Mapping[str, Any]) -> bool:
    """Return whether transit multiplexes direct XHTTP REALITY behind Caddy Layer 4."""
    return (
        config.get("role") == "transit"
        and config.get("https") == "caddy"
        and bool(config.get("direct_xhttp"))
        and bool(config.get("pinned_exits_enabled"))
    )


def has_pinned_exits(config: Mapping[str, Any]) -> bool:
    """Return whether transit exposes per-exit pinned REALITY inbounds behind Caddy Layer 4."""
    return (
        config.get("role") == "transit"
        and config.get("https") == "caddy"
        and bool(config.get("pinned_exits_enabled"))
        and bool((config.get("transit") or {}).get("outbound_files"))
    )


def has_warp_inbound(config: Mapping[str, Any]) -> bool:
    """Return whether transit exposes a dedicated AUTO WARP client inbound."""
    return config.get("role") == "transit" and bool(config.get("warp_inbound"))


def is_local_reality(config: Mapping[str, Any]) -> bool:
    """Return whether transit uses its own domain as SNI and a local Caddy TLS target."""
    return config.get("reality_sni_mode") == "local"


def reality_sni_names(config: Mapping[str, Any]) -> list[str]:
    """Return the effective REALITY serverNames list for the configured mode."""
    if is_local_reality(config):
        return [config["domain"]]
    return list(config["reality_sni"])


def reality_target_address(config: Mapping[str, Any]) -> str:
    """Return the effective REALITY target host:port for the configured mode."""
    if is_local_reality(config):
        return f"127.0.0.1:{config['reality_local_target_port']}"
    names = config["reality_sni"]
    return config.get("reality_target", f"{names[0]}:443")


def _validate_reality_sni_mode(
    config: dict[str, Any], explicit: Mapping[str, Any], *, restoring: bool,
) -> None:
    role = config["role"]
    if role == "transit" and config["https"] == "caddy" and "domain" in config:
        reserved = {
            config["panel_domain"], config["subscription_domain"],
            *(backend["origin"] for backend in config["cdn"]),
        }
        if config["domain"] in reserved:
            raise ValueError(
                "domain must differ from panel_domain, subscription_domain, and CDN origin domains on transit with Caddy."
            )
    supports_local = role == "transit" and config["https"] == "caddy" and config["reality"]
    external_explicit = bool(({"reality_sni", "reality_target"} | SNI_RUN_FIELDS) & explicit.keys())
    if "reality_sni_mode" in explicit:
        mode = explicit["reality_sni_mode"]
        if mode not in REALITY_SNI_MODES:
            raise ValueError("reality_sni_mode must be local or external.")
        if mode == "local":
            if not supports_local:
                raise ValueError("reality_sni_mode: local requires role: transit with https: caddy and reality: true.")
            if "domain" not in config:
                raise ValueError("reality_sni_mode: local requires domain.")
            if external_explicit:
                raise ValueError(
                    "Remove reality_sni, reality_target, and SNI scan options when reality_sni_mode is local."
                )
            config.setdefault("reality_local_target_port", DEFAULT_LOCAL_TARGET_PORT)
            config.pop("reality_sni", None)
            config.pop("reality_target", None)
            return
        if "reality_local_target_port" in explicit:
            raise ValueError("reality_local_target_port requires reality_sni_mode: local.")
        config.pop("reality_local_target_port", None)
        return

    if role != "transit" or not supports_local or restoring or external_explicit:
        if "reality_local_target_port" in explicit:
            raise ValueError("reality_local_target_port requires reality_sni_mode: local.")
        config.pop("reality_local_target_port", None)
        if role == "transit" and supports_local:
            config["reality_sni_mode"] = "external"
        else:
            config.pop("reality_sni_mode", None)
        return

    config["reality_sni_mode"] = "local"
    if "domain" not in config:
        raise ValueError("reality_sni_mode: local requires domain.")
    config.setdefault("reality_local_target_port", DEFAULT_LOCAL_TARGET_PORT)


def _absolute_file(value: object, field: str) -> None:
    if not isinstance(value, str) or "\0" in value or not Path(value).is_absolute():
        raise ValueError(f"{field} must be an absolute path.")


def _validate_role(config: dict[str, Any], force: bool, *, restoring: bool, explicit: Mapping[str, Any]) -> None:
    from setup3ui.panel.warp import DEFAULT_WARP_ENDPOINT, validate_warp_endpoint

    role = config["role"]
    has_inbounds = config["reality"] or config["direct_xhttp"] or bool(config["cdn"])
    for field in ("routing_file", "dns_file"):
        if field in config:
            if role not in ("transit", "exit"):
                raise ValueError(f"{field} requires the transit or exit role.")
            _absolute_file(config[field], field)
    if "transit" in config and role != "transit":
        raise ValueError("transit settings require the transit role.")
    exit_slug = _exit_node_slug(config) if role == "exit" else "exit"
    if "exit_client" in config:
        if role != "exit":
            raise ValueError("exit_client requires the exit role.")
        config["exit_client"] = _exit_client(
            config["exit_client"], force, default_name=f"transit-{exit_slug}",
        )
    exit_warp_fields = ("warp", "warp_outbound_file", "warp_endpoint", "warp_exit_client")
    if role != "exit":
        for field in exit_warp_fields:
            if field in config:
                raise ValueError(f"{field} requires the exit role.")
    else:
        warp_enabled = config.setdefault("warp", True)
        if type(warp_enabled) is not bool:
            raise ValueError("warp must be true or false.")
        config["warp_endpoint"] = validate_warp_endpoint(
            config.get("warp_endpoint", DEFAULT_WARP_ENDPOINT), "warp_endpoint",
        )
        if "warp_outbound_file" in config:
            _absolute_file(config["warp_outbound_file"], "warp_outbound_file")
            if not warp_enabled:
                raise ValueError("warp_outbound_file requires warp: true.")
        if not warp_enabled:
            if "warp_exit_client" in explicit and explicit["warp_exit_client"] is not False:
                raise ValueError("warp_exit_client requires warp: true.")
            config["warp_exit_client"] = False
        elif "warp_exit_client" in config:
            config["warp_exit_client"] = _exit_client(
                config["warp_exit_client"], force, field_label="warp_exit_client",
                default_name=f"warp-{exit_slug}",
            )
            if isinstance(config.get("exit_client"), dict) and isinstance(config["warp_exit_client"], dict):
                if config["exit_client"]["name"].casefold() == config["warp_exit_client"]["name"].casefold():
                    raise ValueError("exit_client.name and warp_exit_client.name must be different.")
                if config["exit_client"]["export_outbound"] == config["warp_exit_client"]["export_outbound"]:
                    raise ValueError("exit_client.export_outbound and warp_exit_client.export_outbound must be different.")
    transit_warp_fields = (
        "warp_inbound", "warp_domain", "warp_backend_port", "warp_local_target_port",
        "warp_remark", "warp_tag", "warp_address",
    )
    transit_pinned_fields = (
        "direct_xhttp_backend_port",
        "pinned_exits_enabled",
        "pinned_exits_failback_enabled",
        "pinned_exits_failback_exclude_from_sub",
        "pinned_exits",
    )
    if role != "transit":
        for field in (*transit_warp_fields, *transit_pinned_fields):
            if field in config:
                raise ValueError(f"{field} requires the transit role.")
    if role == "panel" and has_inbounds:
        raise ValueError("The panel role does not support client transports.")
    if role == "transit":
        block = config.get("transit", {})
        if not isinstance(block, dict):
            raise ValueError("transit must be a mapping.")
        config["transit"] = _clean_fields(block, TRANSIT_FIELDS, "transit", force)
        if not has_inbounds:
            raise ValueError("The transit role requires at least one client transport.")
        transit = config["transit"]
        if type(transit.setdefault("allow_pending_exits", False)) is not bool:
            raise ValueError("transit.allow_pending_exits must be true or false.")
        files = transit.setdefault("outbound_files", [])
        if not isinstance(files, list):
            raise ValueError("transit.outbound_files must be a list of absolute paths.")
        for path in files:
            _absolute_file(path, "transit.outbound_files")
        warp_files = transit.setdefault("warp_outbound_files", [])
        if not isinstance(warp_files, list):
            raise ValueError("transit.warp_outbound_files must be a list of absolute paths.")
        for path in warp_files:
            _absolute_file(path, "transit.warp_outbound_files")
        if "warp_inbound" in explicit:
            if type(explicit["warp_inbound"]) is not bool:
                raise ValueError("warp_inbound must be true or false.")
            if not explicit["warp_inbound"] and warp_files:
                raise ValueError("transit.warp_outbound_files requires warp_inbound: true.")
            config["warp_inbound"] = explicit["warp_inbound"]
        else:
            config["warp_inbound"] = bool(warp_files)
        if config["warp_inbound"]:
            if config["https"] != "caddy" or not config["reality"]:
                raise ValueError("warp_inbound requires role: transit with https: caddy and reality: true.")
            if "warp_domain" in config:
                config["warp_domain"] = _hostname(config["warp_domain"], "warp_domain")
            elif "domain" in config:
                config["warp_domain"] = f"warp.{config['domain']}"
            else:
                raise ValueError("warp_inbound requires domain or warp_domain.")
            reserved = {
                config.get("domain"),
                config["panel_domain"],
                config["subscription_domain"],
                *(backend["origin"] for backend in config["cdn"]),
            }
            if config["warp_domain"] in reserved:
                raise ValueError(
                    "warp_domain must differ from domain, panel_domain, subscription_domain, and CDN origin domains."
                )
            config.setdefault("warp_backend_port", DEFAULT_WARP_BACKEND_PORT)
            config.setdefault("warp_local_target_port", DEFAULT_WARP_LOCAL_TARGET_PORT)
            config.setdefault("warp_remark", DEFAULT_WARP_REMARK)
        else:
            for field in transit_warp_fields[1:]:
                if field in explicit:
                    raise ValueError(f"{field} requires warp_inbound: true.")
                config.pop(field, None)
        if not files and not warp_files and not (transit["allow_pending_exits"] or restoring):
            raise ValueError("Transit requires outbound files or transit.allow_pending_exits: true.")
        for field in (
            "pinned_exits_enabled",
            "pinned_exits_failback_enabled",
            "pinned_exits_failback_exclude_from_sub",
        ):
            if type(config.setdefault(field, False)) is not bool:
                raise ValueError(f"{field} must be true or false.")
        if config["https"] != "caddy":
            if explicit.get("pinned_exits_enabled") is True:
                raise ValueError("pinned_exits_enabled requires role: transit with https: caddy.")
            config["pinned_exits_enabled"] = False
        if config["pinned_exits_enabled"]:
            if "domain" not in config and "pinned_exits" not in explicit:
                raise ValueError("pinned_exits_enabled requires domain.")
            if "pinned_exits" in config:
                from setup3ui.panel.pinned import validate_pinned_overrides

                config["pinned_exits"] = validate_pinned_overrides(config["pinned_exits"], force=force)
            if has_caddy_xhttp_l4(config):
                config.setdefault("direct_xhttp_backend_port", DEFAULT_DIRECT_XHTTP_BACKEND_PORT)
            else:
                if "direct_xhttp_backend_port" in explicit:
                    raise ValueError(
                        "direct_xhttp_backend_port requires transit with Caddy, direct_xhttp: true, "
                        "and pinned_exits_enabled: true."
                    )
                config.pop("direct_xhttp_backend_port", None)
        else:
            if "direct_xhttp_backend_port" in explicit:
                raise ValueError("direct_xhttp_backend_port requires pinned_exits_enabled: true.")
            if "pinned_exits" in explicit:
                raise ValueError("pinned_exits requires pinned_exits_enabled: true.")
            if explicit.get("pinned_exits_failback_enabled") is True:
                raise ValueError("pinned_exits_failback_enabled requires pinned_exits_enabled: true.")
            if explicit.get("pinned_exits_failback_exclude_from_sub") is True:
                raise ValueError("pinned_exits_failback_exclude_from_sub requires pinned_exits_enabled: true.")
            config["pinned_exits_failback_exclude_from_sub"] = False
            config.pop("direct_xhttp_backend_port", None)
            config.pop("pinned_exits", None)


def _exit_node_slug(config: Mapping[str, Any]) -> str:
    for field in ("domain", "reality_address", "direct_xhttp_address", "panel_domain"):
        value = config.get(field)
        if isinstance(value, str) and value.strip():
            label = value.strip().split(".", 1)[0].lower()
            label = re.sub(r"[^a-z0-9-]+", "-", label).strip("-")[:56].rstrip("-")
            if label:
                return label
    return "exit"


def _exit_client(
    raw: object, force: bool, *, field_label: str = "exit_client", default_name: str | None = None,
) -> dict[str, Any] | bool:
    from setup3ui.panel.clients import CLIENT_NAME, FLOW_CHOICES, VISION, validate_selection

    if raw is False:
        return False
    fields = {"name", "inbounds", "flow", "export_inbound", "export_outbound"}
    if not isinstance(raw, dict):
        raise ValueError(f"{field_label} must be a mapping or false.")
    options = _clean_fields(raw, fields, field_label, force)
    if options.setdefault("flow", VISION) not in FLOW_CHOICES:
        raise ValueError(f"{field_label}.flow must be xtls-rprx-vision or none.")
    if options.get("name") == "auto" and default_name:
        options["name"] = default_name
    if not isinstance(name := options.get("name"), str) or not CLIENT_NAME.fullmatch(name):
        raise ValueError(f"{field_label}.name must be a valid VLESS client name.")
    tags = options.get("inbounds")
    if tags == "all":
        tags = ["all"]
    if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
        raise ValueError(f"{field_label}.inbounds must be all or a list of tags.")
    try:
        validate_selection(tags)
    except ValueError as exc:
        raise ValueError(f"{field_label}.inbounds: {exc}") from exc
    export = options.get("export_inbound")
    if not isinstance(export, str) or not export.strip() or any(char in export for char in "\0\r\n"):
        raise ValueError(f"{field_label}.export_inbound must be auto or an inbound tag.")
    if "all" not in tags and export != "auto" and export not in tags:
        raise ValueError(f"{field_label}.export_inbound must be included in {field_label}.inbounds.")
    if options.get("export_outbound") == "auto":
        safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-") or "exit"
        options["export_outbound"] = f"{safe_name}.json"
    filename = options.get("export_outbound")
    if not isinstance(filename, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.json", filename):
        raise ValueError(f"{field_label}.export_outbound must be a JSON filename within outbounds/.")
    return options | {"inbounds": tags}


def nftguard_allowlist(value: object, version: int) -> str:
    """Normalize a comma-separated list of addresses or CIDRs of one family."""
    field = "nftguard.allow_cidrs" if version == 4 else "nftguard.allow_cidrs6"
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a comma-separated string.")
    networks = []
    for item in re.split(r"[ ,]+", value.strip()):
        if not item:
            continue
        try:
            network = ip_network(item, strict=False)
        except ValueError as exc:
            raise ValueError(f"{field} contains an invalid IP address or CIDR: {item}.") from exc
        if network.version != version or "%" in item:
            raise ValueError(f"{field} must contain IPv{version} addresses or CIDRs without zone IDs.")
        networks.append(str(network))
    return ",".join(dict.fromkeys(networks))


def _nftguard_options(raw: object, force: bool) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("nftguard must be a mapping.")
    options = NFTGUARD_DEFAULTS | _clean_fields(raw, NFTGUARD_DEFAULTS, "nftguard", force)
    for field in ("enabled", "dry_run", "enable_vk_output"):
        if type(options[field]) is not bool:
            raise ValueError(f"nftguard.{field} must be true or false.")
    options["allow_cidrs"] = nftguard_allowlist(options["allow_cidrs"], 4)
    options["allow_cidrs6"] = nftguard_allowlist(options["allow_cidrs6"], 6)
    return options


def _validate_sni_options(config: dict[str, Any]) -> None:
    if not SNI_RUN_FIELDS.intersection(config):
        return
    if not (config["reality"] or config["direct_xhttp"]):
        raise ValueError("REALITY SNI options require TCP REALITY or direct XHTTP REALITY.")
    auto = config.get("reality_sni_auto")
    if type(auto) is not bool:
        raise ValueError("reality_sni_auto must be true or false.")
    if not auto:
        if (SNI_RUN_FIELDS - {"reality_sni_auto"}).intersection(config):
            raise ValueError("Scan settings require reality_sni_auto: true.")
        if "reality_sni" not in config:
            raise ValueError("Set reality_sni when reality_sni_auto is false.")
        return
    if "reality_target" in config:
        raise ValueError("Remove reality_target when using automatic SNI selection.")
    if "reality_sni" not in config:
        raise ValueError("Set reality_sni with fallback names when using automatic SNI selection.")
    mode = config.setdefault("reality_sni_scan", "top10")
    if mode not in ("top10", "scanner"):
        raise ValueError("reality_sni_scan must be top10 or scanner.")
    if mode == "scanner":
        _validate_scanner_options(config)
    elif "reality_sni_scan_cidr" in config or "reality_sni_scan_timeout" in config:
        raise ValueError("CIDR and timeout require reality_sni_scan: scanner.")


def scanner_subnet(value: object) -> IPv4Network:
    """Validate a scanner target and normalize its host bits."""
    if not isinstance(value, str) or "/" not in value:
        raise ValueError("Enter an IPv4 CIDR, such as 192.0.2.0/28.")
    network = IPv4Network(value, strict=False)
    if network.prefixlen == 32:
        raise ValueError("Reality Scanner requires an IPv4 subnet wider than /32.")
    return network


def _validate_scanner_options(config: dict[str, Any]) -> None:
    if "reality_sni_scan_cidr" in config:
        config["reality_sni_scan_cidr"] = str(scanner_subnet(config["reality_sni_scan_cidr"]))
    timeout = config.setdefault("reality_sni_scan_timeout", 30)
    if type(timeout) is not int or timeout < 1:
        raise ValueError("reality_sni_scan_timeout must be a positive integer.")


def _run_options(raw: Mapping[str, Any]) -> tuple[str, Path | None, bool]:
    """Read one-time YAML options without adding them to the saved config."""
    action = raw.get("action", "install")
    if action not in ("install", "restore", "reset"):
        raise ValueError("YAML action must be install, restore, or reset.")
    confirmed = raw.get("confirm", False)
    if type(confirmed) is not bool:
        raise ValueError("confirm must be true or false.")
    source = raw.get("backup_file")
    if source is not None and (not isinstance(source, str) or not Path(source).is_absolute()):
        raise ValueError("backup_file must be an absolute path.")
    if source and action == "reset":
        raise ValueError("Use restore instead of reset with a backup file.")
    return action, Path(source) if source else None, confirmed


def _clean_fields(data: Mapping[str, Any], allowed: Iterable[str], label: str, force: bool) -> dict[str, Any]:
    unknown = data.keys() - allowed
    if unknown:
        names = ", ".join(sorted(map(str, unknown)))
        if not force:
            raise ValueError(f"Unknown {label} fields: {names}.")
        print(f"Ignoring unknown {label} fields: {names}.", file=sys.stderr)
    return {key: value for key, value in data.items() if key in allowed}


def _hostname(value: object, field: str) -> str:
    if not isinstance(value, str) or not DOMAIN.fullmatch(value):
        raise ValueError(f"{field} must be a domain name.")
    return value.lower()


def _valid_route(path: str) -> bool:
    return bool(
        re.fullmatch(r"/[A-Za-z0-9_.~-]+(?:/[A-Za-z0-9_.~-]+)*", path)
        and all(segment not in (".", "..") for segment in path.split("/"))
    )


def validate_email(value: object) -> str:
    """Check the ACME contact email."""
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.+%-]+@[A-Za-z0-9.-]+\.[A-Za-z0-9-]+", value):
        raise ValueError("email must be a valid ACME contact email.")
    return value


def validate_docker_user(value: object) -> str:
    """Check the name of a regular Linux user."""
    if not isinstance(value, str) or value == "root" or not re.fullmatch(r"[a-z_][a-z0-9_.-]*", value, re.I):
        raise ValueError("docker_user must be a regular Linux user.")
    return value


def xhttp_path(value: object, field: str, *, allow_root: bool = False) -> str:
    """Resolve a generated path and check the XHTTP route syntax."""
    if value == "generate":
        value = f"/media/hls/{secrets.token_hex(4)}/index.m3u8"
    if not isinstance(value, str) or not ((allow_root and value == "/") or _valid_route(value)):
        raise ValueError(f"{field} must be an absolute URL path with no query string.")
    return value


def _panel_nodes(config: Mapping[str, Any], force: bool) -> list[dict[str, Any]]:
    from setup3ui.panel.nodes import node_options

    raw = config["panel_nodes"]
    if config["role"] != "panel" or not isinstance(raw, list):
        raise ValueError("panel_nodes must be a list and requires the panel role.")
    nodes = []
    names = set()
    urls = set()
    fields = {"name", "url", "token_file", "inbounds", "allow_private_address"}
    for index, value in enumerate(raw):
        label = f"panel_nodes[{index}]"
        if not isinstance(value, dict):
            raise ValueError(f"{label} must be a mapping.")
        node = node_options(_clean_fields(value, fields, label, force), label)
        name, url = node["name"].casefold(), node["url"]
        if name in names or url in urls:
            raise ValueError(f"{label} must have a unique node name and URL.")
        names.add(name)
        urls.add(url)
        nodes.append(node)
    return nodes


def _subscription_hosts(config: Mapping[str, Any], force: bool) -> list[dict[str, Any]]:
    raw = config["subscription_hosts"]
    if config["role"] != "panel" or not isinstance(raw, list):
        raise ValueError("subscription_hosts must be a list and requires the panel role.")
    hosts = []
    identities = set()
    for index, value in enumerate(raw):
        label = f"subscription_hosts[{index}]"
        if not isinstance(value, dict):
            raise ValueError(f"{label} must be a mapping.")
        item = _clean_fields(
            value,
            {
                "node", "address", "tcp_port", "xhttp_port", "tcp_inbound_port", "xhttp_inbound_port",
                "warp_inbound_port", "warp_port", "pinned_tcp_inbound_ports", "pinned_xhttp_inbound_ports",
            },
            label, force,
        )
        node = item.get("node")
        if not isinstance(node, str) or not node.strip() or node in identities:
            raise ValueError(f"{label}.node must be a unique, non-empty node name.")
        identities.add(node)
        item["address"] = _hostname(item.get("address"), f"{label}.address")
        for key, default in (("tcp_port", 443), ("tcp_inbound_port", 8444), ("xhttp_port", 8443)):
            port = item.setdefault(key, default)
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError(f"{label}.{key} must be a port between 1 and 65535.")
        xhttp_inbound_port = item.setdefault("xhttp_inbound_port", item["xhttp_port"])
        if type(xhttp_inbound_port) is not int or not 1 <= xhttp_inbound_port <= 65535:
            raise ValueError(f"{label}.xhttp_inbound_port must be a port between 1 and 65535.")
        if "warp_inbound_port" in item:
            item.setdefault("warp_port", item["tcp_port"])
            for key in ("warp_inbound_port", "warp_port"):
                port = item[key]
                if type(port) is not int or not 1 <= port <= 65535:
                    raise ValueError(f"{label}.{key} must be a port between 1 and 65535.")
        elif "warp_port" in item:
            raise ValueError(f"{label}.warp_port requires {label}.warp_inbound_port.")
        for key in ("pinned_tcp_inbound_ports", "pinned_xhttp_inbound_ports"):
            if key in item:
                ports_list = item[key]
                if (
                    not isinstance(ports_list, list)
                    or any(type(port) is not int or not 1 <= port <= 65535 for port in ports_list)
                    or len(set(ports_list)) != len(ports_list)
                ):
                    raise ValueError(f"{label}.{key} must be a list of unique ports between 1 and 65535.")
        hosts.append(item)
    return hosts


def _read_cdns(config: Mapping[str, Any], force: bool) -> list[dict[str, Any]]:
    cdns: list[dict[str, Any]] = []
    used_ports: set[int] = set()
    for i, source in enumerate(config["cdn"]):
        label = f"cdn[{i}]"
        if not isinstance(source, dict):
            raise ValueError(f"{label} must be a mapping.")
        cdn = _clean_fields(source, CDN_FIELDS, label, force)
        if cdn.get("provider") not in CDN_PROVIDERS:
            raise ValueError(f"{label}.provider must be {format_cdn_providers()}.")
        for field in ("tag", "remark"):
            if field in cdn and (not isinstance(cdn[field], str) or not cdn[field].strip()):
                raise ValueError(f"{label}.{field} must be a non-empty string.")
        cdn["edge"] = _hostname(cdn.get("edge"), f"{label}.edge")
        cdn["origin"] = _hostname(cdn.get("origin", config.get("origin_domain")), f"{label}.origin")
        if cdn["origin"] in (config["panel_domain"], config["subscription_domain"]):
            raise ValueError(f"{label}.origin must differ from the panel and subscription domains.")
        if "port" not in cdn:
            port = 8080
            while port in used_ports:
                port += 1
            cdn["port"] = port
        if type(cdn["port"]) is int:
            used_ports.add(cdn["port"])
        path = cdn["path"] = xhttp_path(cdn.get("path", XHTTP_EXAMPLE), f"{label}.path")
        for other in cdns:
            if other["origin"] == cdn["origin"] and (
                path == other["path"] or path.startswith(other["path"] + "/") or other["path"].startswith(path + "/")
            ):
                raise ValueError(f"{label}.path overlaps with {other['path']} on {cdn['origin']}.")
        cdns.append(cdn)
    return cdns


def port_plan(config: Mapping[str, Any]) -> dict[str, int]:
    """Assign the ports needed by setup and reject duplicate assignments."""
    caddy = config["https"] == "caddy"
    ports = {"ACME HTTP": 80, "Panel": config["panel_port"], "Subscriptions": config["subscription_port"]}
    if caddy:
        ports["Caddy HTTPS"] = 443
    if config["reality"]:
        ports["TCP REALITY"] = config["reality_backend_port" if caddy else "reality_port"]
    if is_local_reality(config):
        ports["REALITY local target"] = config["reality_local_target_port"]
    if has_warp_inbound(config):
        ports["WARP TCP REALITY"] = config["warp_backend_port"]
        ports["WARP local target"] = config["warp_local_target_port"]
    if config["direct_xhttp"]:
        if has_caddy_xhttp_l4(config):
            ports["Caddy XHTTP L4"] = config["direct_xhttp_port"]
            ports["Direct XHTTP REALITY"] = config["direct_xhttp_backend_port"]
        else:
            ports["Direct XHTTP REALITY"] = config["direct_xhttp_port"]
    if has_pinned_exits(config):
        from setup3ui.panel.pinned import resolve_pinned_exits

        for pinned in resolve_pinned_exits(config, strict=False):
            if pinned.tcp_backend_port is not None:
                ports[f"Pinned {pinned.slug} TCP REALITY"] = pinned.tcp_backend_port
            if pinned.xhttp_backend_port is not None:
                ports[f"Pinned {pinned.slug} XHTTP REALITY"] = pinned.xhttp_backend_port
            ports[f"Pinned {pinned.slug} local target"] = pinned.local_target_port
    ports.update({f"CDN {i + 1} backend": cdn["port"] for i, cdn in enumerate(config["cdn"])})
    owners: dict[int, str] = {}
    for label, port in ports.items():
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError(f"{label} requires a port from 1 to 65535.")
        if port in owners:
            raise ValueError(f"Port {port} is assigned to {owners[port]} and {label}.")
        owners[port] = label
    return ports


def use_saved_paths(raw: object, current: Mapping[str, Any], config: dict[str, Any]) -> None:
    """Reuse a generated path when the same YAML is applied again."""
    if not isinstance(raw, dict):
        return
    if raw.get("direct_xhttp_path") == "generate" and current["direct_xhttp"]:
        config["direct_xhttp_path"] = current["direct_xhttp_path"]
    saved_ports = {backend["port"]: backend for backend in current["cdn"]}
    if "cdn" in raw:
        for backend, source in zip(config["cdn"], raw["cdn"], strict=True):
            old = saved_ports.get(backend["port"])
            if source.get("path") == "generate" and old and old["provider"] == backend["provider"]:
                backend["path"] = old["path"]
