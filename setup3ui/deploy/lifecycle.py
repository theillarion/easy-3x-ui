"""Update or remove a managed installation."""

import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from setup3ui.certificates.acme import certificate_lock
from setup3ui.certificates.renewal import UNIT, UNIT_DIR
from setup3ui.config import has_warp_inbound, is_local_reality
from setup3ui.deploy.caddy import prepare_caddy_image
from setup3ui.deploy.compose import PANEL_IMAGE
from setup3ui.deploy.managed import (
    ROLE_STATE_FILE, backup_installation, compose, restore_role_state, restore_snapshot,
)
from setup3ui.deploy.nftguard import STATE_DIRECTORY, remove_table
from setup3ui.deploy.role_apply import finish_role, prepare_role, verify_restored_xray, write_role
from setup3ui.deploy.transit import apply_transit, prepare_transit
from setup3ui.host.commands import run
from setup3ui.host.docker import docker
from setup3ui.host.files import atomic_write
from setup3ui.panel.api import PanelAPI
from setup3ui.panel.bootstrap import credentials, initialize_database, resolve_credentials
from setup3ui.panel.health import (
    database_subscription_enabled, verify_https, verify_local_reality_target, verify_subscriptions_disabled,
)
from setup3ui.panel.clients import has_exit_client, prepare_exit_client
from setup3ui.panel.inbounds import create_inbounds, write_host
from setup3ui.panel.managed_inbounds import panel_host_changes
from setup3ui.panel.nodes import (
    apply_node_remove, apply_node_replace, apply_nodes, check_node_files, prepare_node_remove,
    prepare_node_replace, prepare_nodes,
)
from setup3ui.panel.pinned import resolve_pinned_exits
from setup3ui.panel.restore import settings
from setup3ui.panel.role_state import TRANSIT_PHASE, read_role_state
from setup3ui.panel.roles import load_role_inputs
from setup3ui.panel.tls import configure_panel_tls


def _panel_health(directory: Path, config: Mapping[str, Any]) -> None:
    rows = settings(directory / "db" / "x-ui.db")
    caddy = config["https"] == "caddy"
    verify_https(
        config["panel_domain"], 443 if caddy else config["panel_port"], rows.get("webBasePath") or "/", {200, 302, 303}
    )
    if database_subscription_enabled(rows):
        verify_https(
            config["subscription_domain"],
            443 if caddy else config["subscription_port"],
            (rows.get("subPath") or "/sub/") + "setup-check-missing",
            {404},
        )
    else:
        verify_subscriptions_disabled(config["subscription_port"])
    if is_local_reality(config):
        verify_local_reality_target(config["domain"], config["reality_local_target_port"], directory / "www")
    elif caddy and config.get("role") == "transit" and "domain" in config:
        verify_https(config["domain"], 443, "/", {200})
    if has_warp_inbound(config):
        verify_local_reality_target(config["warp_domain"], config["warp_local_target_port"], directory / "www")
    for pinned in resolve_pinned_exits(config, strict=False):
        verify_local_reality_target(pinned.domain, pinned.local_target_port, directory / "www")


def _image_id(name: str) -> str:
    return docker("image", "inspect", "--format", "{{.Id}}", name, capture=True).stdout.strip()


def _rollback_panel(directory: Path, previous_id: str, image_name: str, backup: Path) -> None:
    compose(directory, "stop", "panel")
    db = directory / "db" / "x-ui.db"
    for suffix in ("-wal", "-shm"):
        db.with_name(db.name + suffix).unlink(missing_ok=True)
    atomic_write(db, (backup / "x-ui.db").read_bytes(), 0o600)
    backup_compose = backup / "compose.yml"
    if backup_compose.is_file():
        atomic_write(directory / "compose.yml", backup_compose.read_bytes(), 0o600)
    docker("image", "tag", previous_id, image_name)
    compose(directory, "up", "-d", "--no-deps", "--force-recreate", "panel")


def update(directory: Path, config: Mapping[str, Any], component: str | None) -> None:
    """Update images explicitly, preserving the previous state before a restart."""
    import yaml

    compose_path = directory / "compose.yml"
    definition = json.loads(compose(directory, "config", "--format", "json", capture=True).stdout)
    services = definition["services"]
    active = ["panel", "caddy" if config["https"] == "caddy" else "certbot"]
    if component and component not in active:
        raise ValueError(f"This installation uses {' and '.join(active)}.")
    for service in [component] if component else active:
        if service == "certbot":
            with certificate_lock(directory):
                docker("pull", "certbot/certbot:latest")
                current = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
                current["services"]["certbot"]["image"] = "certbot/certbot:latest"
                atomic_write(compose_path, yaml.safe_dump(current, sort_keys=False).encode(), 0o600)
            print("Certbot image updated.")
            continue
        image_name = services[service]["image"]
        target_image = PANEL_IMAGE if service == "panel" else image_name
        container = compose(directory, "ps", "-q", service, capture=True).stdout.strip()
        if not container:
            raise ValueError(f"Start the {service} container before updating it.")
        old_id = docker("inspect", "--format", "{{.Image}}", container, capture=True).stdout.strip()
        if service == "caddy":
            prepare_caddy_image(image_name, refresh=True)
        else:
            docker("pull", target_image)
        if _image_id(target_image) == old_id and image_name == target_image:
            print(f"{service} is up to date.")
            continue
        backup = backup_installation(directory) if service == "panel" else None
        try:
            if service == "caddy":
                compose(
                    directory,
                    "run",
                    "--rm",
                    "--no-deps",
                    "-T",
                    "caddy",
                    "caddy",
                    "validate",
                    "--config",
                    "/etc/caddy/Caddyfile",
                )
            elif image_name != target_image:
                current = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
                current["services"]["panel"]["image"] = target_image
                atomic_write(compose_path, yaml.safe_dump(current, sort_keys=False).encode(), 0o600)
            compose(directory, "up", "-d", "--no-deps", "--force-recreate", service)
            _panel_health(directory, config)
            if service == "panel" and config.get("role") in ("exit", "transit"):
                verify_restored_xray(directory, config["role"], timeout=120.0)
        except (ValueError, OSError, subprocess.CalledProcessError, KeyboardInterrupt):
            try:
                if backup:
                    _rollback_panel(directory, old_id, image_name, backup)
                else:
                    docker("image", "tag", old_id, image_name)
                    compose(directory, "up", "-d", "--no-deps", "--force-recreate", service)
                _panel_health(directory, config)
            except (OSError, ValueError, subprocess.CalledProcessError) as exc:
                raise ValueError(
                    f"{service} rollback failed. Backup: {backup or 'previous Docker image ' + old_id}."
                ) from exc
            raise
        with (directory / "logs" / "setup.log").open("a", encoding="utf-8") as log:
            log.write(f"Updated {service}.\n")
        print(f"{service} updated.")


def uninstall(directory: Path, *, purge: bool) -> None:
    """Remove the managed containers. Keep local data unless purge was confirmed."""
    from setup3ui.host.geo import COUNTRY_CACHE

    if directory == Path("/") or directory in (Path("/opt"), Path("/var"), Path("/usr")):
        raise ValueError("Use a directory dedicated to this installation.")
    config = directory / "config.yml"
    if purge and list(directory.iterdir()) == [directory / COUNTRY_CACHE]:
        (directory / COUNTRY_CACHE).unlink()
        directory.rmdir()
        return
    timer_service = UNIT_DIR / f"{UNIT}.service"
    if timer_service.is_file() and f" {directory} " in timer_service.read_text(encoding="utf-8"):
        run("systemctl", "disable", "--now", f"{UNIT}.timer")
        run("systemctl", "stop", f"{UNIT}.service")
        timer_service.unlink()
        (UNIT_DIR / f"{UNIT}.timer").unlink(missing_ok=True)
        run("systemctl", "daemon-reload")
    try:
        remove_table(directory)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        detail = getattr(exc, "stderr", None) or str(exc)
        raise ValueError(f"Could not remove the nftguard table. Files kept in {directory}. {detail.strip()}") from exc
    compose(directory, "down")
    if purge:
        (directory / ROLE_STATE_FILE).unlink(missing_ok=True)
        # Only delete paths used by this installer.
        for name in (
            "db", "certs", "certbot-work", "certbot-log", "backups", "logs", "caddy-data", "caddy-state", STATE_DIRECTORY,
            "roles", "presets",
        ):
            path = directory / name
            if path.is_symlink():
                path.unlink()
            elif path.is_dir():
                shutil.rmtree(path)
        for name in (".certificate-applied", ".certificate.lock", COUNTRY_CACHE):
            (directory / name).unlink(missing_ok=True)
    for name in ("caddy-config", "www"):
        path = directory / name
        if path.is_symlink():
            path.unlink()
        elif purge and path.is_dir():
            shutil.rmtree(path)
    if purge:
        config.unlink()
        (directory / "compose.yml").unlink()
        try:
            directory.rmdir()
        except OSError:
            print(f"Other files remain in {directory}.")
    else:
        print(f"Saved data and configuration: {directory}.")


def reset(directory: Path, config: Mapping[str, Any], auth: Mapping[str, Any], *, interactive: bool = True) -> None:
    """Replace the database after backing up the current one."""
    import yaml

    settings_path = auth.get("xui_settings_file", config.get("xui_settings_file"))
    settings_path_changed = settings_path != config.get("xui_settings_file")
    if settings_path_changed:
        config = dict(config) | {"xui_settings_file": settings_path}
    role = config.get("role", "none")
    inputs = load_role_inputs(config)
    check_node_files(config)
    if role == "transit" and not inputs.outbounds:
        if (read_role_state(directory, role).get(TRANSIT_PHASE) == "active"
                or not config["transit"]["allow_pending_exits"]):
            raise ValueError("Resetting this transit requires at least one outbound file.")
    username, password, generated_username, generated_password = resolve_credentials(auth, interactive=interactive)
    compose_config = yaml.safe_load((directory / "compose.yml").read_text(encoding="utf-8"))
    image = compose_config["services"]["panel"]["image"]
    backup = backup_installation(directory)
    proxy = config["https"] == "caddy"
    panel = config["panel_domain"]
    database_dir = directory / "db"
    with tempfile.TemporaryDirectory(prefix=".reset-", dir=directory) as stage:
        old_db = Path(stage) / "old-db"
        compose(directory, "stop", "panel")
        try:
            database_dir.rename(old_db)
            database_dir.mkdir(mode=0o700)
            token = initialize_database(directory, image, username, password)
            panel_url, sub_url, _ = configure_panel_tls(
                directory,
                panel,
                config["panel_port"],
                config["subscription_domain"],
                config["subscription_port"],
                fresh=True,
                tls_at_panel=not proxy,
            )
            compose(directory, "up", "-d", "--no-deps", "panel")
            _panel_health(directory, config)
            has_inbounds = config["reality"] or config["direct_xhttp"] or config["cdn"]
            apply_role = role != "none" or bool(inputs.xui_settings)
            if apply_role or has_inbounds:
                port = 443 if proxy else config["panel_port"]
                api = PanelAPI(panel, port, settings(database_dir / "x-ui.db")["webBasePath"])
                api.login(username, password)
                if role == "transit":
                    prepared = prepare_transit(directory, config, inputs, api, fresh=True)
                    role_update = apply_transit(
                        directory, api, prepared, enable_clients=lambda: create_inbounds(api, config, image),
                    )
                    _panel_health(directory, config)
                    finish_role(directory, config, role_update)
                elif apply_role:
                    role_update = prepare_role(directory, config, inputs, api, fresh=True)
                    write_role(directory, api, role_update)
                    _panel_health(directory, config)
                    finish_role(directory, config, role_update)
                if config.get("panel_nodes"):
                    apply_nodes(api, prepare_nodes(api, config["panel_nodes"]))
                    for host in panel_host_changes(api, config):
                        write_host(api, host)
                if has_inbounds and role != "transit":
                    create_inbounds(api, config, image)
            os.chmod(database_dir / "x-ui.db", 0o600)
            subscription_enabled = database_subscription_enabled(settings(database_dir / "x-ui.db"))
            if settings_path_changed:
                atomic_write(directory / "config.yml", yaml.safe_dump(dict(config), sort_keys=False).encode(), 0o600)
            if has_exit_client(config):
                prepare_exit_client(api, directory, config).apply(api)
        except (OSError, ValueError, subprocess.CalledProcessError, KeyboardInterrupt):
            try:
                if old_db.is_dir():
                    compose(directory, "stop", "panel")
                    if database_dir.exists():
                        shutil.rmtree(database_dir)
                    old_db.rename(database_dir)
                    restore_role_state(directory, backup)
                    if settings_path_changed:
                        atomic_write(directory / "config.yml", (backup / "config.yml").read_bytes(), 0o600)
                compose(directory, "up", "-d", "--no-deps", "panel")
                _panel_health(directory, config)
                if role != "none":
                    verify_restored_xray(directory, role)
            except (OSError, ValueError, subprocess.CalledProcessError) as exc:
                raise ValueError(f"Reset rollback failed. Database backup: {backup / 'x-ui.db'}.") from exc
            raise
    print(f"Previous database: {backup / 'x-ui.db'}")
    print(f"Panel: {panel_url}")
    if generated_username:
        print(f"Panel username: {username}")
    if generated_password:
        print(f"Panel password: {password}")
    print(f"Subscription base URL: {sub_url}" if subscription_enabled else "Local subscriptions are disabled.")
    print(f"Node API token: {token}")


def rotate_token(directory: Path, config: Mapping[str, Any], name: str) -> None:
    """Replace an API token after taking a backup and stopping the panel."""
    import re

    import yaml

    definition = yaml.safe_load((directory / "compose.yml").read_text(encoding="utf-8"))
    image = definition["services"]["panel"]["image"]
    backup = backup_installation(directory)
    compose(directory, "stop", "panel")
    try:
        result = docker(
            "run",
            "--rm",
            "--network",
            "none",
            "--mount",
            f"type=bind,source={directory / 'db'},target=/etc/x-ui",
            "--entrypoint",
            "/app/x-ui",
            image,
            "setting",
            "-getApiToken",
            "-tokenName",
            name,
            "-tokenScope",
            "node-sync",
            capture=True,
        )
        token = re.search(r"(?m)^apiToken:\s*([A-Za-z0-9_-]+)\s*$", result.stdout)
        if not token:
            raise ValueError("3x-ui did not return a node token.")
        compose(directory, "up", "-d", "--no-deps", "panel")
        _panel_health(directory, config)
    except (ValueError, OSError, subprocess.CalledProcessError, KeyboardInterrupt):
        try:
            _rollback_panel(directory, _image_id(image), image, backup)
            _panel_health(directory, config)
        except (ValueError, OSError, subprocess.CalledProcessError) as exc:
            raise ValueError(f"Token rollback failed. Backup: {backup}.") from exc
        raise
    print(f"Node API token: {token.group(1)}")


def _sync_panel_nodes_config(
    directory: Path,
    config: Mapping[str, Any],
    name: str,
    replacement: Mapping[str, Any] | None,
    *,
    before_write: Callable[[], None] | None = None,
) -> bool:
    import yaml

    nodes = list(config.get("panel_nodes") or ())
    index = next((i for i, item in enumerate(nodes) if str(item.get("name", "")).casefold() == name.casefold()), None)
    if replacement is None:
        if index is None:
            return False
        updated = [*nodes[:index], *nodes[index + 1:]]
    elif index is None:
        updated = [*nodes, dict(replacement)]
    else:
        updated = [*nodes[:index], dict(replacement), *nodes[index + 1:]]
    if updated == nodes:
        return False
    if before_write is not None:
        before_write()
    atomic_write(directory / "config.yml", yaml.safe_dump(dict(config) | {"panel_nodes": updated}, sort_keys=False).encode(), 0o600)
    return True


def _run_with_panel_rollback(
    directory: Path,
    config: Mapping[str, Any],
    action: Callable[[Callable[[], None]], None],
) -> Path | None:
    backup: Path | None = None

    def mark_write() -> None:
        nonlocal backup
        if backup is None:
            backup = backup_installation(directory)

    try:
        action(mark_write)
    except (OSError, ValueError, subprocess.CalledProcessError, KeyboardInterrupt) as failure:
        if backup is not None:
            try:
                compose(directory, "stop", "panel")
                restore_snapshot(directory, backup)
                compose(directory, "up", "-d", "--no-deps", "panel")
                _panel_health(directory, config)
                print(f"Previous installation restored. Backup: {backup}.")
            except (OSError, ValueError, subprocess.CalledProcessError) as exc:
                applied = str(failure).rstrip(".") or type(failure).__name__
                reason = str(exc).rstrip(".")
                raise ValueError(
                    f"Could not roll back. Operation failed: {applied}. Rollback failed: {reason}. Backup: {backup}."
                ) from exc
        raise
    return backup


def remove_panel_node(
    directory: Path,
    config: Mapping[str, Any],
    api: PanelAPI,
    name: str,
    *,
    interactive: bool,
    confirmed: bool,
) -> None:
    """Remove a direct node from the central panel with backup and rollback."""
    if config.get("role") != "panel":
        raise ValueError("Manage nodes on the installation with role: panel.")
    removal = prepare_node_remove(api, name)
    if not confirmed:
        if not interactive:
            raise ValueError("Removing a node requires confirmation. Use --yes to confirm.")
        if input(f"Back up the panel and remove node {removal.name} and its synced inbounds? [y/N] ").strip().lower() not in {"y", "yes"}:
            print("Node removal cancelled.")
            return

    def run_action(mark_write: Callable[[], None]) -> None:
        apply_node_remove(api, removal, before_write=mark_write)
        _sync_panel_nodes_config(directory, config, removal.name, None, before_write=mark_write)

    backup = _run_with_panel_rollback(directory, config, run_action)
    if any(host.get("node") == removal.name for host in config.get("subscription_hosts", ())):
        print(f"Note: subscription_hosts in {directory / 'config.yml'} still references {removal.name}.")
    if backup:
        print(f"Backup: {backup}")


def replace_panel_node(
    directory: Path,
    config: Mapping[str, Any],
    api: PanelAPI,
    option: Mapping[str, Any],
    *,
    interactive: bool,
    confirmed: bool,
    reattach_clients: bool = True,
) -> None:
    """Replace or update a direct node on the central panel with backup and rollback."""
    if config.get("role") != "panel":
        raise ValueError("Manage nodes on the installation with role: panel.")
    replacement = prepare_node_replace(api, option, reattach_clients=reattach_clients)
    if not replacement.in_place and not confirmed:
        if not interactive:
            raise ValueError("Replacing a node with a new GUID requires confirmation. Use --yes to confirm.")
        if input(f"Back up the panel and replace node {replacement.name} (new GUID)? [y/N] ").strip().lower() not in {"y", "yes"}:
            print("Node replacement cancelled.")
            return

    updated_nodes = list(config.get("panel_nodes") or ())
    idx = next(
        (i for i, item in enumerate(updated_nodes) if str(item.get("name", "")).casefold() == replacement.name.casefold()),
        None,
    )
    if idx is not None:
        updated_nodes[idx] = dict(option)
    updated_config = dict(config) | {"panel_nodes": updated_nodes}

    def run_action(mark_write: Callable[[], None]) -> None:
        apply_node_replace(api, replacement, before_write=mark_write, config=updated_config)
        _sync_panel_nodes_config(directory, config, replacement.name, option, before_write=mark_write)

    backup = _run_with_panel_rollback(directory, config, run_action)
    if backup:
        print(f"Backup: {backup}")


def add_panel_node(
    directory: Path,
    config: Mapping[str, Any],
    api: PanelAPI,
    option: Mapping[str, Any],
) -> None:
    """Register one node, persist it to panel_nodes, and reconcile its Hosts."""
    from setup3ui.panel.inbounds import write_host
    from setup3ui.panel.managed_inbounds import panel_host_changes
    from setup3ui.panel.nodes import apply_nodes, prepare_nodes

    if config.get("role") != "panel":
        raise ValueError("Manage nodes on the installation with role: panel.")
    updates = prepare_nodes(api, [option])
    name = str(option["name"])

    def run_action(mark_write: Callable[[], None]) -> None:
        apply_nodes(api, updates, before_write=mark_write)
        _sync_panel_nodes_config(directory, config, name, option, before_write=mark_write)
        updated_nodes = [
            *(item for item in config.get("panel_nodes") or () if str(item.get("name", "")).casefold() != name.casefold()),
            dict(option),
        ]
        updated_cfg = dict(config) | {"panel_nodes": updated_nodes}
        for change in panel_host_changes(api, updated_cfg, node_name=name):
            mark_write()
            write_host(api, change)

    backup = _run_with_panel_rollback(directory, config, run_action)
    if backup:
        print(f"Backup: {backup}")


def sync_panel_nodes(
    directory: Path,
    config: Mapping[str, Any],
    api: PanelAPI,
    *,
    name: str | None = None,
) -> None:
    """Synchronize registered nodes and reconcile their managed Hosts on the central panel."""
    from setup3ui.panel.inbounds import write_host
    from setup3ui.panel.managed_inbounds import panel_host_changes
    from setup3ui.panel.nodes import apply_nodes, prepare_nodes

    if config.get("role") != "panel":
        raise ValueError("Manage nodes on the installation with role: panel.")
    nodes = list(config.get("panel_nodes") or ())
    if name is not None:
        targets = [item for item in nodes if str(item.get("name", "")).casefold() == name.casefold()]
        if not targets:
            raise ValueError(f"Node {name!r} is not listed in panel_nodes.")
    else:
        targets = nodes
    if not targets:
        print("No panel_nodes configured.")
        return
    updates = prepare_nodes(api, targets)

    def run_action(mark_write: Callable[[], None]) -> None:
        apply_nodes(api, updates, before_write=mark_write)
        for target in targets:
            for change in panel_host_changes(api, config, node_name=target["name"]):
                mark_write()
                write_host(api, change)

    backup = _run_with_panel_rollback(directory, config, run_action)
    if backup:
        print(f"Backup: {backup}")
