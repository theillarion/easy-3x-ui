"""Apply domain and inbound changes to a managed installation."""

import getpass
import re
import subprocess
import sys
import time
from collections.abc import Iterable, Mapping
from copy import deepcopy
from pathlib import Path
from typing import Any

from setup3ui.certificates.acme import issue_certificate
from setup3ui.certificates.renewal import install_renewal_timer
from setup3ui.config import (
    has_caddy_xhttp_l4, has_pinned_exits, has_warp_inbound, is_local_reality, reality_sni_names,
    reality_target_address,
)
from setup3ui.deploy.caddy import render_caddy
from setup3ui.deploy.lifecycle import _panel_health
from setup3ui.deploy.managed import ROLE_STATE_FILE, backup_installation, compose, restore_snapshot
from setup3ui.deploy.role_apply import (
    _xray_from_api, check_xray, finish_role, prepare_role, revise_xray_template,
    verify_restored_xray, verify_running_inbounds, verify_running_xray, write_role, write_xray,
)
from setup3ui.deploy.transit import TransitActivationTimeout, apply_transit, prepare_transit, verify_blocked
from setup3ui.host.dns import check_dns
from setup3ui.host.files import atomic_write
from setup3ui.host.preflight import tcp_listeners
from setup3ui.host.reality import check_external_target_loop, probe, report_probes
from setup3ui.panel.api import PanelAPI
from setup3ui.panel.clients import (
    has_exit_client, has_warp_exit_client, prepare_exit_client, prepare_warp_exit_client,
)
from setup3ui.panel.health import verify_local_reality_target
from setup3ui.panel.inbounds import (
    SubscriptionOrder, _pinned_inbounds, _warp_reality, add_inbound, build_cdn_inbound,
    cdn_host_remark, default_reality_tag, default_warp_tag, disabled_configured_inbound_tags, host_remark,
    inbound_remark, pinned_host_remark, prepare_host, write_host,
)
from setup3ui.panel.managed_inbounds import listener, panel_host_changes, read_inbounds, retag_template
from setup3ui.panel.nodes import apply_nodes, prepare_nodes
from setup3ui.panel.pinned import resolve_pinned_exits
from setup3ui.panel.restore import settings
from setup3ui.panel.role_state import read_role_state, retag_role_state, write_role_state
from setup3ui.panel.roles import load_role_inputs, with_transit_block
from setup3ui.panel.tls import configure_panel_tls
from setup3ui.panel.vless import DEFAULT_REALITY_FINGERPRINT

REALITY_SNI_KEYS = {"reality_sni_mode", "reality_sni", "reality_target", "reality_local_target_port"}
TRANSPORT_KEYS = REALITY_SNI_KEYS | {"direct_xhttp_path", "reality_address"}
LOCKED_TRANSIT_KEYS = {"direct_xhttp_path", "reality_address", "inbound_templates"}


LOCAL_ADMIN_TOKEN_NAME = "setup-3x-ui-cli"
_API_TOKEN_RE = re.compile(r"(?m)^apiToken:\s*([A-Za-z0-9._~+/-]+=*)\s*$")


def _mint_local_admin_token(directory: Path) -> str | None:
    """Request an ephemeral admin API token directly from the running 3x-ui container."""
    try:
        result = compose(
            directory,
            "exec",
            "-T",
            "panel",
            "/app/x-ui",
            "setting",
            "-getApiToken",
            "-tokenName",
            LOCAL_ADMIN_TOKEN_NAME,
            "-tokenScope",
            "admin",
            capture=True,
            timeout=10,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None
    stdout = getattr(result, "stdout", None)
    if not isinstance(stdout, str):
        return None
    match = _API_TOKEN_RE.search(stdout)
    return match.group(1) if match else None


def _login(directory: Path, config: Mapping[str, Any], auth: Mapping[str, Any], *, interactive: bool) -> PanelAPI:
    database = settings(directory / "db" / "x-ui.db")
    port = 443 if config["https"] == "caddy" else config["panel_port"]
    api = PanelAPI(config["panel_domain"], port, database.get("webBasePath") or "/")
    token = _mint_local_admin_token(directory)
    if token:
        api.use_token(token)
        return api
    username, password = auth.get("admin_username"), auth.get("admin_password")
    if interactive and sys.stdin.isatty():
        if not isinstance(username, str) or not username:
            username = input("Current panel username: ").strip()
        if not isinstance(password, str) or not password:
            password = getpass.getpass("Current panel password: ")
    if not isinstance(username, str) or not isinstance(password, str) or not username or not password:
        raise ValueError("Provide admin_username and admin_password for panel API changes.")
    code = ""
    if api.needs_two_factor():
        if not interactive or not sys.stdin.isatty():
            raise ValueError("Panel API changes on a panel with 2FA need a terminal.")
        code = getpass.getpass("Current 2FA code: ")
    api.login(username, password, code)
    return api


def _migrate_reality_fingerprint(stream: dict[str, Any], config: Mapping[str, Any]) -> None:
    """Replace the old built-in profile only on managed REALITY listeners."""
    if stream.get("security") != "reality":
        return
    template = "direct_xhttp" if stream["network"] == "xhttp" else "reality"
    if template in config.get("inbound_templates", {}):
        return
    settings = stream["realitySettings"].setdefault("settings", {})
    if settings.get("fingerprint") in (None, "", "chrome"):
        settings["fingerprint"] = DEFAULT_REALITY_FINGERPRINT


def _edit_reality(inbound: dict[str, Any], desired: Mapping[str, Any], *, is_xhttp: bool) -> None:
    stream = inbound["streamSettings"]
    reality = stream.get("realitySettings")
    expected = "xhttp" if is_xhttp else "tcp"
    if stream.get("network") not in {expected, "raw" if not is_xhttp else expected} or not isinstance(reality, dict):
        raise ValueError(f"{inbound['tag']} is not the expected REALITY inbound.")
    names = reality_sni_names(desired)
    reality.update(serverNames=names, target=reality_target_address(desired))
    reality.setdefault("settings", {}).update(serverName=names[0])
    if is_xhttp:
        stream["xhttpSettings"]["path"] = desired["direct_xhttp_path"]
    elif desired["https"] == "caddy":
        proxies = stream.get("externalProxy")
        if isinstance(proxies, list) and len(proxies) == 1:
            proxies[0].update(dest=desired["reality_address"], remark=host_remark(desired["reality_address"]))


def _ensure_exit_sniffing(inbound: dict[str, Any]) -> None:
    sniffing = inbound.get("sniffing")
    if not isinstance(sniffing, dict):
        sniffing = {}
    if not isinstance(sniffing.get("destOverride"), list) or not sniffing["destOverride"]:
        sniffing["destOverride"] = ["http", "tls", "quic"]
    sniffing["enabled"] = True
    sniffing["routeOnly"] = False
    inbound["sniffing"] = sniffing


def _sync_cdn(inbound: dict[str, Any], backend: Mapping[str, Any], config: Mapping[str, Any] | None = None) -> None:
    stream = inbound["streamSettings"]
    if stream.get("network") != "xhttp" or stream.get("security") != "none":
        raise ValueError(f"{inbound['tag']} is not an XHTTP CDN inbound.")
    proxies = stream.get("externalProxy")
    if not isinstance(proxies, list) or len(proxies) != 1:
        raise ValueError(f"{inbound['tag']} must have one external proxy.")
    stream["xhttpSettings"]["path"] = backend["path"]
    proxies[0]["dest"] = backend["edge"]
    if backend.get("remark"):
        inbound["remark"] = backend["remark"]
    proxies[0]["remark"] = cdn_host_remark(backend, config or {})


def _reload_caddy(directory: Path) -> None:
    compose(directory, "exec", "-T", "caddy", "caddy", "reload", "--config", "/etc/caddy/Caddyfile")


def _wait_port_released(port: int, *, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while True:
        holders = [
            owners
            for listener_port, _, owners in tcp_listeners()
            if listener_port == port and (not owners or any(not owner.startswith("caddy ") for owner in owners))
        ]
        if not holders:
            return
        if time.monotonic() >= deadline:
            raise ValueError(f"TCP port {port} was not released before reloading Caddy.")
        time.sleep(min(0.25, max(0.0, deadline - time.monotonic())))


def check_same_role(current: Mapping[str, Any], desired: Mapping[str, Any]) -> None:
    """Refuse a change to the installed role before changing any settings."""
    installed = current.get("role", "none")
    requested = desired.get("role", "none")
    if installed != requested:
        raise ValueError(f"Changing the installed role from {installed} to {requested} requires migration.")


def apply_config(
    directory: Path,
    current: Mapping[str, Any],
    desired: Mapping[str, Any],
    auth: Mapping[str, Any],
    *,
    interactive: bool = True,
    force_role_conflicts: bool = False,
    allow_remove_pinned: bool = False,
    allow_remove_cdn: bool = False,
) -> None:
    """Apply supported config changes with rollback from a local snapshot."""
    import yaml

    check_same_role(current, desired)
    fixed = {
        "https",
        "install_dir",
        "panel_port",
        "subscription_port",
        "reality_port",
        "reality_backend_port",
        "direct_xhttp_port",
        "reality",
        "direct_xhttp",
        "docker_user",
        "nftguard",
    }
    for key in fixed:
        if current.get(key) != desired.get(key):
            raise ValueError(f"Changing {key} on an existing install is unavailable.")
    previous_cdns = {item["port"]: item for item in current["cdn"]}
    next_cdns = {item["port"]: item for item in desired["cdn"]}
    removed_cdns = previous_cdns.keys() - next_cdns.keys()
    kept_cdns = previous_cdns.keys() & next_cdns.keys()
    if removed_cdns and not allow_remove_cdn:
        raise ValueError("Keep existing CDN ports when applying a config.")
    added = next_cdns.keys() - previous_cdns.keys()
    needed_ports = set(added)
    if is_local_reality(desired) and (
        not is_local_reality(current)
        or desired["reality_local_target_port"] != current.get("reality_local_target_port")
    ):
        needed_ports.add(desired["reality_local_target_port"])
    need_local_stage = (
        desired["https"] == "caddy"
        and is_local_reality(desired)
        and (
            not is_local_reality(current)
            or desired["domain"] != current.get("domain")
            or desired["reality_local_target_port"] != current.get("reality_local_target_port")
        )
    )
    added_warp_inbound = has_warp_inbound(desired) and not has_warp_inbound(current)
    if has_warp_inbound(desired) and (
        not has_warp_inbound(current) or desired["warp_backend_port"] != current.get("warp_backend_port")
    ):
        needed_ports.add(desired["warp_backend_port"])
    if has_warp_inbound(desired) and (
        not has_warp_inbound(current) or desired["warp_local_target_port"] != current.get("warp_local_target_port")
    ):
        needed_ports.add(desired["warp_local_target_port"])
    need_warp_stage = (
        desired["https"] == "caddy"
        and has_warp_inbound(desired)
        and (
            not has_warp_inbound(current)
            or desired["warp_domain"] != current.get("warp_domain")
            or desired["warp_local_target_port"] != current.get("warp_local_target_port")
        )
    )
    current_pinned = resolve_pinned_exits(current, strict=False)
    desired_pinned = resolve_pinned_exits(desired, strict=False)
    current_pinned_by_slug = {item.slug: item for item in current_pinned}
    desired_pinned_by_slug = {item.slug: item for item in desired_pinned}
    old_order = SubscriptionOrder(current, current_pinned_by_slug)
    order = SubscriptionOrder(desired, desired_pinned_by_slug)
    added_pinned = [item for item in desired_pinned if item.slug not in current_pinned_by_slug]
    removed_pinned = [item for item in current_pinned if item.slug not in desired_pinned_by_slug]
    removed_warp_inbound = has_warp_inbound(current) and not has_warp_inbound(desired)
    migrating_xhttp_to_caddy = has_caddy_xhttp_l4(desired) and not has_caddy_xhttp_l4(current)
    if has_caddy_xhttp_l4(desired) and (
        not has_caddy_xhttp_l4(current)
        or desired["direct_xhttp_backend_port"] != current.get("direct_xhttp_backend_port")
    ):
        needed_ports.add(desired["direct_xhttp_backend_port"])
    for item in desired_pinned:
        prev_pinned = current_pinned_by_slug.get(item.slug)
        if item.tcp_backend_port is not None and (
            prev_pinned is None or item.tcp_backend_port != prev_pinned.tcp_backend_port
        ):
            needed_ports.add(item.tcp_backend_port)
        if item.xhttp_backend_port is not None and (
            prev_pinned is None or item.xhttp_backend_port != prev_pinned.xhttp_backend_port
        ):
            needed_ports.add(item.xhttp_backend_port)
        if prev_pinned is None or item.local_target_port != prev_pinned.local_target_port:
            needed_ports.add(item.local_target_port)
    need_pinned_stage = [
        (item.domain, item.local_target_port)
        for item in desired_pinned
        if (prev_pinned := current_pinned_by_slug.get(item.slug)) is None
        or item.domain != prev_pinned.domain
        or item.local_target_port != prev_pinned.local_target_port
    ] if desired["https"] == "caddy" else []
    for port, address, owners in tcp_listeners():
        if port in needed_ports:
            raise ValueError(f"TCP port {port} is in use at {address} by {', '.join(owners) or 'unknown owner'}.")
        if (need_local_stage or need_warp_stage or need_pinned_stage) and port == 80 and (
            not owners or any(not owner.startswith("caddy ") for owner in owners)
        ):
            raise ValueError(
                f"TCP port 80 for ACME HTTP-01 is in use at {address} by {', '.join(owners) or 'unknown owner'}."
            )
    changed = {name for name in desired.keys() | current.keys() if desired.get(name) != current.get(name)}
    role = desired.get("role", "none")
    if role == "transit" and (
        changed & LOCKED_TRANSIT_KEYS
        or (not allow_remove_pinned and removed_warp_inbound)
        or (has_caddy_xhttp_l4(current) and not has_caddy_xhttp_l4(desired))
        or (not allow_remove_pinned and has_pinned_exits(current) and not has_pinned_exits(desired))
        or (not allow_remove_pinned and bool(removed_pinned))
    ):
        raise ValueError("Keep the existing client transports when reapplying a transit role.")
    for port in kept_cdns:
        if previous_cdns[port]["provider"] != next_cdns[port]["provider"]:
            raise ValueError(f"Provider of the existing CDN on {port} cannot change.")
        if role == "transit" and any(
            previous_cdns[port].get(key) != next_cdns[port].get(key) for key in ("path", "edge", "origin")
        ):
            raise ValueError("Keep existing CDN endpoints when reapplying a transit role.")
    inputs = load_role_inputs(desired)
    apply_role = role != "none" or bool(inputs.xui_settings)
    host_changes = []
    node_updates = []
    node_changes = False
    changes: list[dict[str, Any]] = []
    enable_changes: dict[int, bool] = {}
    aliases: dict[str, str] = {}
    observed_tags: list[str] = []
    deleted_inbound_ids: list[int] = []
    deleted_inbound_tags: set[str] = set()
    api = None
    local_inbounds = current["reality"] or current["direct_xhttp"] or previous_cdns or has_warp_inbound(current) or bool(current_pinned)
    flags: dict[str, str] = {}
    saved_tags: dict[str, str] = {}
    if local_inbounds or added or apply_role:
        api = _login(directory, current, auth, interactive=interactive)
        inbounds = read_inbounds(api) if local_inbounds else []
        occupied = {item.get("tag") for item in inbounds}

        def plan_inbound(inbound: dict[str, Any], previous: dict[str, Any], tag: str) -> None:
            _migrate_reality_fingerprint(inbound["streamSettings"], desired)
            old_tag = previous["tag"]
            observed_tags.append(old_tag)
            if tag in {"", "api"} or tag != old_tag and tag in occupied | set(aliases.values()):
                raise ValueError(f"Cannot rename inbound {old_tag} to occupied or reserved tag {tag}.")
            if old_tag != tag:
                aliases[old_tag] = tag
            inbound["tag"] = tag
            if "enable" in inbound and "enable" in previous and inbound["enable"] != previous["enable"]:
                enable_changes[inbound["id"]] = bool(inbound["enable"])
            if inbound != previous:
                changes.append(inbound)

        for name, xhttp in (("reality", False), ("direct_xhttp", True)):
            if not current[name]:
                continue
            current_port = (
                (current["direct_xhttp_backend_port"] if has_caddy_xhttp_l4(current) else current["direct_xhttp_port"])
                if xhttp
                else current["reality_backend_port" if current["https"] == "caddy" else "reality_port"]
            )
            previous = listener(inbounds, current_port, "xhttp" if xhttp else "tcp", "reality")
            inbound = deepcopy(previous)
            order.apply(inbound, "failback" if xhttp else "primary", previous=old_order)
            transport_keys = TRANSPORT_KEYS - ({"reality_address"} if xhttp else {"direct_xhttp_path"})
            if changed & transport_keys:
                _edit_reality(inbound, desired, is_xhttp=xhttp)
            if xhttp:
                inbound["enable"] = bool(desired.get("direct_xhttp_enabled", True))
                if has_caddy_xhttp_l4(desired):
                    inbound["listen"] = "127.0.0.1"
                    inbound["port"] = desired["direct_xhttp_backend_port"]
            exclude_from_sub = bool(
                desired.get("direct_xhttp_exclude_from_sub" if xhttp else "reality_exclude_from_sub", False)
            )
            if exclude_from_sub or "excludeFromSub" in previous:
                inbound["excludeFromSub"] = exclude_from_sub
            if role == "exit":
                _ensure_exit_sniffing(inbound)
            remark = desired.get(f"{name}_remark", inbound["remark"])
            inbound["remark"] = inbound_remark(desired, remark, flags)
            tag = desired.get(f"{name}_tag", default_reality_tag(desired, xhttp=xhttp))
            saved_tags[f"{name}_tag"] = tag
            plan_inbound(inbound, previous, tag)
            if xhttp:
                address = desired.get("direct_xhttp_address") or desired.get("reality_address") or desired["panel_domain"]
                host = prepare_host(
                    api, inbound["id"], address, desired["direct_xhttp_port"], xhttp=True,
                    previous_address=current.get("direct_xhttp_address"),
                )
            elif desired["https"] == "caddy" and "reality_address" not in changed:
                host = prepare_host(api, inbound["id"], desired["reality_address"], 443, xhttp=False)
            else:
                host = None
            if host:
                host_changes.append(host)

        if has_warp_inbound(current) and not removed_warp_inbound:
            previous = listener(inbounds, current["warp_backend_port"], "tcp", "reality")
            inbound = deepcopy(previous)
            order.apply(inbound, "warp", previous=old_order)
            stream = inbound["streamSettings"]
            reality = stream["realitySettings"]
            reality.update(
                serverNames=[desired["warp_domain"]],
                target=f"127.0.0.1:{desired['warp_local_target_port']}",
            )
            reality.setdefault("settings", {}).update(serverName=desired["warp_domain"])
            proxies = stream.get("externalProxy")
            if isinstance(proxies, list) and len(proxies) == 1:
                proxies[0].update(dest=desired["warp_address"], remark=host_remark(desired["warp_address"]))
            inbound["remark"] = inbound_remark(desired, desired["warp_remark"], flags)
            tag = desired.get("warp_tag", default_warp_tag(desired))
            saved_tags["warp_tag"] = tag
            plan_inbound(inbound, previous, tag)
            if "warp_address" not in changed:
                host = prepare_host(api, inbound["id"], desired["warp_address"], 443, xhttp=False)
                if host:
                    host_changes.append(host)
        elif added_warp_inbound:
            saved_tags["warp_tag"] = desired.get("warp_tag", default_warp_tag(desired))

        for item in desired_pinned:
            prev_pinned = current_pinned_by_slug.get(item.slug)
            if prev_pinned is None:
                continue
            if item.tcp_backend_port is not None and prev_pinned.tcp_backend_port is not None and item.tcp_tag is not None:
                previous = listener(inbounds, prev_pinned.tcp_backend_port, "tcp", "reality")
                inbound = deepcopy(previous)
                order.apply(inbound, "pinned", item.slug, previous=old_order)
                stream = inbound["streamSettings"]
                reality = stream["realitySettings"]
                reality.update(
                    serverNames=[item.domain],
                    target=f"127.0.0.1:{item.local_target_port}",
                )
                reality.setdefault("settings", {}).update(serverName=item.domain)
                pinned_label = pinned_host_remark(desired["reality_address"], item.slug)
                proxies = stream.get("externalProxy")
                if isinstance(proxies, list) and len(proxies) == 1:
                    proxies[0].update(dest=desired["reality_address"], remark=pinned_label)
                inbound["listen"] = "127.0.0.1"
                inbound["port"] = item.tcp_backend_port
                inbound["enable"] = item.tcp_enabled
                if item.tcp_exclude_from_sub or "excludeFromSub" in previous:
                    inbound["excludeFromSub"] = item.tcp_exclude_from_sub
                inbound["remark"] = inbound_remark(desired, item.tcp_remark, flags, flag_host=item.exit_address)
                plan_inbound(inbound, previous, item.tcp_tag)
                if "reality_address" not in changed:
                    host = prepare_host(api, inbound["id"], desired["reality_address"], 443, xhttp=False, remark=pinned_label)
                    if host:
                        host_changes.append(host)
            if item.xhttp_backend_port is not None and prev_pinned.xhttp_backend_port is not None and item.xhttp_tag is not None:
                previous = listener(inbounds, prev_pinned.xhttp_backend_port, "xhttp", "reality")
                inbound = deepcopy(previous)
                order.apply(inbound, "pinned_failback", item.slug, previous=old_order)
                stream = inbound["streamSettings"]
                reality = stream["realitySettings"]
                reality.update(
                    serverNames=[item.domain],
                    target=f"127.0.0.1:{item.local_target_port}",
                )
                reality.setdefault("settings", {}).update(serverName=item.domain)
                stream["xhttpSettings"]["path"] = desired["direct_xhttp_path"]
                inbound["listen"] = "127.0.0.1"
                inbound["port"] = item.xhttp_backend_port
                inbound["enable"] = item.xhttp_enabled
                if item.xhttp_exclude_from_sub or "excludeFromSub" in previous:
                    inbound["excludeFromSub"] = item.xhttp_exclude_from_sub
                inbound["remark"] = inbound_remark(desired, item.xhttp_remark, flags, flag_host=item.exit_address)
                plan_inbound(inbound, previous, item.xhttp_tag)
                address = desired.get("direct_xhttp_address") or desired.get("reality_address") or desired["panel_domain"]
                host = prepare_host(
                    api, inbound["id"], address, desired["direct_xhttp_port"], xhttp=True,
                    previous_address=current.get("direct_xhttp_address"),
                    remark=pinned_host_remark(address, item.slug),
                )
                if host:
                    host_changes.append(host)

        if allow_remove_pinned:
            for item in removed_pinned:
                deleted_inbound_tags.update(item.inbound_tags)
                for port_value, net_name in (
                    (item.tcp_backend_port, "tcp"),
                    (item.xhttp_backend_port, "xhttp"),
                ):
                    if port_value is None:
                        continue
                    try:
                        entry = listener(inbounds, port_value, net_name, "reality")
                        deleted_inbound_ids.append(entry["id"])
                        if isinstance(entry.get("tag"), str) and entry["tag"]:
                            deleted_inbound_tags.add(entry["tag"])
                    except ValueError:
                        pass
            if removed_warp_inbound:
                deleted_inbound_tags.add(current.get("warp_tag", default_warp_tag(current)))
                try:
                    entry = listener(inbounds, current["warp_backend_port"], "tcp", "reality")
                    deleted_inbound_ids.append(entry["id"])
                    if isinstance(entry.get("tag"), str) and entry["tag"]:
                        deleted_inbound_tags.add(entry["tag"])
                except ValueError:
                    pass

        if allow_remove_cdn:
            for port in sorted(removed_cdns):
                deleted_inbound_tags.add(build_cdn_inbound(previous_cdns[port], current)["tag"])
                try:
                    entry = listener(inbounds, port, "xhttp", "none")
                    deleted_inbound_ids.append(entry["id"])
                    if isinstance(entry.get("tag"), str) and entry["tag"]:
                        deleted_inbound_tags.add(entry["tag"])
                except ValueError:
                    pass

        for port in sorted(kept_cdns):
            backend = next_cdns[port]
            previous = listener(inbounds, port, "xhttp", "none")
            inbound = deepcopy(previous)
            order.apply(inbound, "cdn", port, previous=old_order)
            template = build_cdn_inbound(backend, desired, order=order)
            expected_host_remark = cdn_host_remark(backend, desired)
            current_proxies = inbound["streamSettings"].get("externalProxy")
            current_host_remark = (
                current_proxies[0].get("remark")
                if isinstance(current_proxies, list) and current_proxies and isinstance(current_proxies[0], Mapping)
                else None
            )
            if (
                any(previous_cdns[port].get(key) != backend.get(key) for key in ("path", "edge", "remark"))
                or current_host_remark != expected_host_remark
            ):
                _sync_cdn(inbound, backend, desired)
            if role == "exit":
                _ensure_exit_sniffing(inbound)
            inbound["remark"] = inbound_remark(desired, backend.get("remark", inbound["remark"]), flags)
            plan_inbound(inbound, previous, template["tag"])
            if previous_cdns[port]["edge"] == backend["edge"]:
                proxy = template["streamSettings"]["externalProxy"][0]
                host = prepare_host(
                    api, inbound["id"], backend["edge"], proxy["port"], xhttp=False, security="tls",
                    remark=expected_host_remark,
                )
                if host:
                    host_changes.append(host)
        node_updates = prepare_nodes(api, desired.get("panel_nodes", ()))
        node_changes = any(node.needs_write(api) or not node.synced(api) for node in node_updates)
        if not node_changes:
            host_changes.extend(panel_host_changes(api, desired))

    caddy = desired["https"] == "caddy"
    caddyfile = directory / "caddy-config" / "Caddyfile"
    new_caddyfile = render_caddy(desired).encode() if caddy else b""
    caddy_changed = caddy and caddyfile.read_bytes() != new_caddyfile
    role_update = None
    transit = None
    exit_client = None
    warp_exit_client = None
    provision_exit = has_exit_client(desired)
    provision_warp_exit = has_warp_exit_client(desired)
    if apply_role:
        assert api is not None
        if role == "transit":
            added_cdn_tags = [build_cdn_inbound(next_cdns[port], desired, order=order)["tag"] for port in sorted(added)]
            added_tags = (
                ([saved_tags["warp_tag"]] if added_warp_inbound else [])
                + [tag for item in added_pinned for tag in item.inbound_tags]
                + added_cdn_tags
            )
            adding_clients = bool(added_warp_inbound or added_pinned or added)
            expected = (
                [*observed_tags, *added_tags]
                if (local_inbounds and adding_clients)
                else (observed_tags if local_inbounds else None)
            )
            transit = prepare_transit(
                directory, desired, inputs, api, force=force_role_conflicts,
                expected_tags=expected, adding_clients=adding_clients,
                extra_allow_disabled=disabled_configured_inbound_tags(current),
                exclude_tags=deleted_inbound_tags,
                allow_deactivate_transit=allow_remove_pinned,
            )
            role_update = transit.update
        else:
            role_update = prepare_role(
                directory, desired, inputs, api, force=force_role_conflicts,
                fresh=role == "none" and not (directory / ROLE_STATE_FILE).exists(),
            )
        if provision_exit and not (changes or added or host_changes):
            exit_client = prepare_exit_client(api, directory, dict(desired) | saved_tags)
        if provision_warp_exit and not (changes or added or host_changes):
            warp_exit_client = prepare_warp_exit_client(api, directory, dict(desired) | saved_tags)
        if (
            not changed and not changes and not host_changes and not caddy_changed
            and not role_update.changes_xray and not role_update.changes_settings
            and role_update.previous == role_update.plan.state
            and not (transit and transit.transition)
            and not (exit_client and exit_client.needs_update(api))
            and not (warp_exit_client and warp_exit_client.needs_update(api))
            and not node_changes
        ):
            if transit and not (transit.exits or transit.warp_exits):
                verify_blocked(api, transit.tags)
            if role != "none":
                verify_running_xray(directory, role_update.plan.template, role=role)
            print("Settings already match.")
            return

    original_template = translated_template = guard = None
    if aliases:
        assert api is not None
        original_template, outbound_url, _ = _xray_from_api(api)
        translated_template = retag_template(original_template, aliases)
        if role == "transit":
            assert transit is not None
            guard = revise_xray_template(
                original_template, with_transit_block(original_template, [*transit.tags, *aliases.values()]),
            )
            check_xray(directory, guard, api=api)
        if role != "none":
            check_xray(directory, translated_template, api=api)

    panel, subscription = desired["panel_domain"], desired["subscription_domain"]
    domains = [panel, subscription, *(item["origin"] for item in next_cdns.values())]
    if caddy and role == "transit" and "domain" in desired:
        domains.append(desired["domain"])
    if caddy and has_warp_inbound(desired):
        domains.append(desired["warp_domain"])
    if caddy:
        domains.extend(item.domain for item in desired_pinned)
    check_dns(domains)
    if not is_local_reality(desired) and (changed & REALITY_SNI_KEYS) and (desired["reality"] or desired["direct_xhttp"]):
        check_external_target_loop(desired, require_resolution=True)
        if role == "transit":
            names = reality_sni_names(desired)
            target = reality_target_address(desired)
            if len(report_probes(probe(name, target) for name in names)) != len(names):
                raise ValueError("A configured REALITY SNI failed its TLS check.")
    web_changed = bool(changed & {"panel_domain", "subscription_domain"})
    certificate_changed = not caddy and (web_changed or "email" in changed)
    backup = backup_installation(directory)
    db_touched = False
    caddy_touched = False
    configuration_touched = False
    pending_timeout = None

    def mark_database_write() -> None:
        nonlocal db_touched
        db_touched = True

    def validate_caddy_bytes(content: bytes) -> None:
        new_config = caddyfile.with_name("candidate.Caddyfile")
        try:
            atomic_write(new_config, content, 0o644)
            compose(
                directory,
                "exec",
                "-T",
                "caddy",
                "caddy",
                "validate",
                "--adapter",
                "caddyfile",
                "--config",
                "/etc/caddy/candidate.Caddyfile",
            )
        finally:
            new_config.unlink(missing_ok=True)

    try:
        if certificate_changed:
            issue_certificate(directory, panel, subscription, desired["email"])
        staging_caddyfile = b""
        if need_local_stage or need_warp_stage or need_pinned_stage:
            stage_kwargs: dict[str, Any] = {}
            if need_local_stage:
                stage_kwargs["staging_local_target"] = (desired["domain"], desired["reality_local_target_port"])
            if need_warp_stage:
                stage_kwargs["staging_warp_local_target"] = (desired["warp_domain"], desired["warp_local_target_port"])
            if need_pinned_stage:
                stage_kwargs["staging_pinned_targets"] = need_pinned_stage
            staging_caddyfile = render_caddy(current, **stage_kwargs).encode()
            validate_caddy_bytes(staging_caddyfile)
        if caddy_changed:
            validate_caddy_bytes(new_caddyfile)
        if need_local_stage or need_warp_stage or need_pinned_stage:
            atomic_write(caddyfile, staging_caddyfile, 0o644)
            caddy_touched = True
            _reload_caddy(directory)
            if need_local_stage:
                verify_local_reality_target(desired["domain"], desired["reality_local_target_port"], directory / "www")
            if need_warp_stage:
                verify_local_reality_target(desired["warp_domain"], desired["warp_local_target_port"], directory / "www")
            for pinned_domain, pinned_port in need_pinned_stage:
                verify_local_reality_target(pinned_domain, pinned_port, directory / "www")

        adding_transit_clients = bool(added_warp_inbound or added_pinned or added)

        def add_cdn_inbounds(ports: Iterable[int]) -> None:
            assert api is not None
            for port in sorted(ports):
                mark_database_write()
                inbound = build_cdn_inbound(next_cdns[port], desired, order=order)
                inbound["remark"] = inbound_remark(desired, inbound["remark"], flags)
                add_inbound(api, inbound, desired)

        def create_transit_clients() -> None:
            assert api is not None
            if added_warp_inbound or added_pinned:
                image = yaml.safe_load((directory / "compose.yml").read_text(encoding="utf-8"))["services"]["panel"]["image"]
                if added_warp_inbound:
                    inbound = _warp_reality(image, dict(desired) | saved_tags)
                    inbound["remark"] = inbound_remark(desired, inbound["remark"], flags)
                    mark_database_write()
                    add_inbound(api, inbound, desired)
                for item in added_pinned:
                    xhttp_addr = desired.get("direct_xhttp_address") or desired.get("reality_address") or desired["panel_domain"]
                    xhttp_label = pinned_host_remark(xhttp_addr, item.slug)
                    for inbound, flag_host in _pinned_inbounds(image, desired, item, order=order):
                        inbound["remark"] = inbound_remark(desired, inbound["remark"], flags, flag_host=flag_host)
                        mark_database_write()
                        is_xhttp = inbound["streamSettings"]["network"] == "xhttp"
                        add_inbound(api, inbound, desired, host_label=xhttp_label if is_xhttp else None)
            add_cdn_inbounds(added)
            api.call("panel/api/server/restartXrayService", {})

        if deleted_inbound_ids:
            assert api is not None
            for inbound_id in deleted_inbound_ids:
                mark_database_write()
                api.call(f"panel/api/inbounds/del/{inbound_id}", {}, sensitive=True, write=True)

        if transit and not aliases and (transit.transition or transit.update.changes_settings or adding_transit_clients or deleted_inbound_ids):
            assert api is not None
            try:
                role_update = apply_transit(
                    directory, api, transit,
                    enable_clients=create_transit_clients if adding_transit_clients else None,
                    before_write=mark_database_write,
                )
            except TransitActivationTimeout as exc:
                if not exc.refreshed_guard:
                    raise
                _panel_health(directory, current)
                finish_role(directory, current, exc.pending)
                pending_timeout = exc
            if deleted_inbound_ids and not transit.transition and not transit.update.changes_settings:
                api.call("panel/api/server/restartXrayService", {})
        if pending_timeout is not None:
            print(f"Transit client traffic remains blocked. Backup: {backup}.")
            raise pending_timeout
        non_transit_added = set() if transit else set(added)
        if api and (changes or non_transit_added):
            if guard is not None:
                assert original_template is not None and transit is not None
                write_xray(api, original_template, guard, outbound_url, before_write=mark_database_write)
                verify_blocked(api, transit.tags)
            for inbound in changes:
                mark_database_write()
                api.call(f"panel/api/inbounds/update/{inbound['id']}", inbound, sensitive=True, write=True)
                if inbound["id"] in enable_changes:
                    api.call(
                        f"panel/api/inbounds/setEnable/{inbound['id']}",
                        {"enable": enable_changes[inbound["id"]]},
                        sensitive=True,
                        write=True,
                    )
            add_cdn_inbounds(non_transit_added)
            api.call("panel/api/server/restartXrayService", {})
            observed = {item["id"]: item for item in read_inbounds(api)}
            for inbound in changes:
                current_item = observed.get(inbound["id"], {})
                if any(
                    current_item.get(key) != inbound[key]
                    for key in ("tag", "remark", "enable", "excludeFromSub", "port", "listen")
                    if key in inbound and (key not in {"enable", "excludeFromSub"} or key in current_item)
                ):
                    raise ValueError(
                        "3x-ui did not retain inbound settings "
                        f"(tag, remark, enable, excludeFromSub, port, listen) for ID {inbound['id']}."
                    )
                if role == "exit" and (current_item.get("sniffing") or {}).get("routeOnly") is not False:
                    raise ValueError(f"3x-ui did not retain sniffing.routeOnly: false for ID {inbound['id']}.")
        elif deleted_inbound_ids and not transit:
            assert api is not None
            api.call("panel/api/server/restartXrayService", {})
        if aliases:
            assert api is not None and original_template is not None and translated_template is not None
            runtime, _, _ = _xray_from_api(api)
            if guard is not None:
                assert transit is not None
                verify_blocked(api, [aliases.get(tag, tag) for tag in transit.tags])
            write_xray(api, runtime, translated_template, outbound_url, before_write=mark_database_write)
            previous = read_role_state(directory, role)
            if previous:
                write_role_state(directory, retag_role_state(previous, original_template, translated_template))
            if transit is not None:
                transit = prepare_transit(
                    directory, desired, inputs, api, force=force_role_conflicts,
                    adding_clients=adding_transit_clients,
                    exclude_tags=deleted_inbound_tags,
                    allow_deactivate_transit=allow_remove_pinned,
                )
                role_update = apply_transit(
                    directory, api, transit,
                    enable_clients=create_transit_clients if adding_transit_clients else None,
                    before_write=mark_database_write,
                )
            elif role_update is not None:
                role_update = prepare_role(directory, desired, inputs, api, force=force_role_conflicts)
        if node_changes:
            assert api is not None
            apply_nodes(api, node_updates, before_write=mark_database_write)
            host_changes.extend(panel_host_changes(api, desired))
        elif role == "panel" and desired.get("panel_nodes"):
            assert api is not None
            host_changes.extend(panel_host_changes(api, desired))
        if host_changes:
            assert api is not None
            for host in host_changes:
                mark_database_write()
                write_host(api, host)
        if not transit and role_update and (role_update.changes_xray or role_update.changes_settings):
            assert api is not None
            write_role(directory, api, role_update, before_write=mark_database_write)
        if web_changed:
            compose(directory, "stop", "panel")
            db_touched = True
            configure_panel_tls(
                directory,
                panel,
                desired["panel_port"],
                subscription,
                desired["subscription_port"],
                tls_at_panel=not caddy,
            )
            compose(directory, "up", "-d", "--no-deps", "panel")
        if caddy_changed:
            if migrating_xhttp_to_caddy:
                _wait_port_released(desired["direct_xhttp_port"])
            atomic_write(caddyfile, new_caddyfile, 0o644)
            caddy_touched = True
            _reload_caddy(directory)
        _panel_health(directory, desired)
        if aliases:
            renamed = set(aliases.values())
            running = {inbound["tag"] for inbound in changes if inbound.get("enable") and inbound["tag"] in renamed}
            verify_running_inbounds(directory, running, set(aliases) | (renamed - running))
        if certificate_changed:
            install_renewal_timer(directory, panel)
        if changed or aliases:
            configuration_touched = True
            persisted = dict(desired) | saved_tags
            atomic_write(directory / "config.yml", yaml.safe_dump(persisted, sort_keys=False).encode(), 0o600)
        if role_update:
            finish_role(directory, desired, role_update)
        if provision_exit:
            assert api is not None
            if web_changed:
                api = _login(directory, desired, auth, interactive=interactive)
            if exit_client is None or web_changed:
                exit_client = prepare_exit_client(api, directory, dict(desired) | saved_tags)
            exit_client.apply(api, before_write=mark_database_write)
        if provision_warp_exit:
            assert api is not None
            if web_changed and not provision_exit:
                api = _login(directory, desired, auth, interactive=interactive)
            if warp_exit_client is None or web_changed:
                warp_exit_client = prepare_warp_exit_client(api, directory, dict(desired) | saved_tags)
            warp_exit_client.apply(api, before_write=mark_database_write)
    except (OSError, ValueError, subprocess.CalledProcessError, KeyboardInterrupt) as failure:
        if failure is pending_timeout:
            raise
        try:
            if role_update and (db_touched or configuration_touched):
                compose(directory, "stop", "panel")
                restore_snapshot(directory, backup)
                if caddy_touched:
                    _reload_caddy(directory)
                compose(directory, "up", "-d", "--no-deps", "panel")
                _panel_health(directory, current)
                if role != "none":
                    verify_restored_xray(directory, role)
                print(f"Previous installation restored. Backup: {backup}.")
            elif caddy_touched and not db_touched and not configuration_touched:
                # Only Caddy changed: keep the running panel and its database.
                atomic_write(caddyfile, (backup / "Caddyfile").read_bytes(), 0o644)
                _reload_caddy(directory)
                _panel_health(directory, current)
                print(f"Previous installation restored. Backup: {backup}.")
            elif not role_update and db_touched:
                compose(directory, "stop", "panel")
                restore_snapshot(directory, backup)
                if caddy_touched:
                    _reload_caddy(directory)
                compose(directory, "up", "-d", "--no-deps", "panel")
                _panel_health(directory, current)
                print(f"Previous installation restored. Backup: {backup}.")
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            # The operator needs both the original failure and the reason the rollback stopped.
            applied = str(failure).rstrip(".") or type(failure).__name__
            reason = str(exc).rstrip(".")
            raise ValueError(
                f"Could not roll back. Apply failed: {applied}. Rollback failed: {reason}. Backup: {backup}."
            ) from exc
        raise
    print(f"Settings applied. Backup: {backup}. Refresh client subscriptions if their settings changed.")
