"""Command-line entry point for setup-3x-ui."""

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

from setup3ui.config import (
    AUTH_FIELDS,
    CDN_PROVIDERS,
    DEFAULT_LOCAL_TARGET_PORT,
    DEFAULTS,
    DOMAIN,
    RUN_FIELDS,
    SNI_RUN_FIELDS,
    _run_options,
    format_cdn_providers,
    is_local_reality,
    merge_config,
    port_plan,
    read_config,
    read_config_yaml,
    reality_sni_names,
    reality_target_address,
    use_saved_paths,
    validate_config,
)

if TYPE_CHECKING:
    from setup3ui.install_draft import Draft


def _backup_reality_defaults(database: Path) -> dict[str, Any]:
    import sqlite3
    from contextlib import closing

    try:
        with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
            rows = db.execute("SELECT stream_settings FROM inbounds WHERE enable = 1 AND protocol = 'vless'").fetchall()
    except sqlite3.Error:
        return {}
    for (raw_stream,) in rows:
        try:
            stream = json.loads(raw_stream or "{}")
        except ValueError:
            continue
        if not isinstance(stream, dict) or stream.get("security") != "reality":
            continue
        reality = stream.get("realitySettings")
        if not isinstance(reality, dict):
            continue
        names = [name.lower() for name in (reality.get("serverNames") or ()) if isinstance(name, str) and DOMAIN.fullmatch(name)]
        target = reality.get("target")
        if not names or not isinstance(target, str) or ":" not in target:
            continue
        host, _, port = target.rpartition(":")
        if not port.isdecimal() or not 1 <= int(port) <= 65535:
            continue
        if host == "127.0.0.1":
            return {"reality_sni_mode": "local", "reality_local_target_port": int(port), "domain": names[0]}
        if DOMAIN.fullmatch(host):
            return {"reality_sni": names, "reality_target": f"{host.lower()}:{port}"}
    return {}


def backup_defaults(source: Path) -> dict[str, Any]:
    """Offer panel domains and ports found in a backup."""
    from setup3ui.panel.restore import settings

    database = source / "x-ui.db" if source.is_dir() else source
    values = settings(database)
    defaults: dict[str, Any] = {}
    bundled_config = source / "config.yml"
    if source.is_dir() and bundled_config.is_file():
        config = read_config(bundled_config, False, restoring=True)
        excluded = AUTH_FIELDS | {"install_dir", "docker_user", "xui_settings_file", "panel_nodes"}
        defaults.update({key: value for key, value in config.items() if key not in excluded})
    else:
        if values.get("webListen") == "127.0.0.1" and not values.get("webCertFile"):
            defaults["https"] = "caddy"
        defaults.update(_backup_reality_defaults(database))
    for label, key in (("panel", "web"), ("subscription", "sub")):
        domain = values.get(f"{key}Domain", "")
        if DOMAIN.fullmatch(domain):
            defaults[f"{label}_domain"] = domain
        port = values.get(f"{key}Port", "")
        if port.isdecimal() and 1 <= int(port) <= 65535:
            defaults[f"{label}_port"] = int(port)
    return defaults


def restore(directory: Path, source: Path | None, confirmed: bool, *, interactive: bool | None = None) -> None:
    """Select a backup and confirm replacement of the local database."""
    from setup3ui.deploy.managed import operation_lock
    from setup3ui.panel.restore import restore_panel

    can_prompt = sys.stdin.isatty() if interactive is None else (interactive and sys.stdin.isatty())
    if source is None:
        if not can_prompt:
            raise ValueError("Set --from to the backup file or directory.")
        choices = sorted((directory / "backups").glob("*/x-ui.db"), reverse=True)
        choices.extend(sorted((directory / "backups").glob("x-ui-*.db"), reverse=True))
        if not choices:
            raise ValueError("No backups found. Use --from to select a file.")
        for number, item in enumerate(choices, 1):
            print(f"{number}. {item} ({item.stat().st_size // 1024} KiB)")
        selection = input("Backup number: ").strip()
        if not selection.isdecimal() or not 1 <= int(selection) <= len(choices):
            raise ValueError("Choose a backup number from the list.")
        source = choices[int(selection) - 1]
    if not confirmed:
        if not can_prompt:
            raise ValueError("Restore replaces the current database. Use --yes to confirm.")
        if input("Back up the current database and replace it? [y/N] ").strip().lower() not in {"y", "yes"}:
            print("Restore cancelled.")
            return
    with operation_lock():
        config = read_config(directory / "config.yml", False, installed=True)
        backup = restore_panel(directory, config, source)
    print(f"Database restored. Previous database: {backup / 'x-ui.db'}")


def change_reality_sni(directory: Path) -> None:
    """Run SNI selection against a managed configuration and apply it on confirmation."""
    from setup3ui.deploy.managed import managed_directory, operation_lock
    from setup3ui.deploy.reconfigure import apply_config
    from setup3ui.interactive import ask_reality_sni, ask_transit_reality_mode

    directory = managed_directory(directory)
    path = directory / "config.yml"
    current = read_config(path, False, installed=True)
    if not (current["reality"] or current["direct_xhttp"]):
        raise ValueError("Enable TCP REALITY or direct XHTTP REALITY first.")
    if current.get("role") == "transit" and current["https"] == "caddy" and current["reality"] and "domain" in current:
        mode = ask_transit_reality_mode(current["domain"], current.get("reality_sni_mode", "local"))
        if mode == "local":
            candidate = {
                key: value for key, value in current.items() if key not in {"reality_sni", "reality_target"}
            } | {
                "reality_sni_mode": "local",
                "reality_local_target_port": current.get("reality_local_target_port", DEFAULT_LOCAL_TARGET_PORT),
            }
        else:
            temp = {key: value for key, value in current.items() if key != "reality_local_target_port"} | {
                "reality_sni_mode": "external",
            }
            candidate = temp | ask_reality_sni(temp)
    else:
        candidate = current | ask_reality_sni(current)
    proposed = validate_config(candidate)
    current_names = reality_sni_names(current)
    current_target = reality_target_address(current)
    proposed_names = reality_sni_names(proposed)
    proposed_target = reality_target_address(proposed)
    print(f"Current REALITY SNI: {', '.join(current_names)}, target: {current_target}")
    print(f"Proposed REALITY SNI: {', '.join(proposed_names)}, target: {proposed_target}")
    if (
        current_names == proposed_names
        and current_target == proposed_target
        and current.get("reality_sni_mode") == proposed.get("reality_sni_mode")
    ):
        print("Settings already match.")
        return
    if input("Apply these REALITY settings? [y/N] ").strip().lower() not in {"y", "yes"}:
        print("REALITY settings unchanged.")
        return
    with operation_lock():
        if read_config(path, False, installed=True) != current:
            raise ValueError("Settings changed during SNI selection. Run reality-sni again.")
        apply_config(directory, current, proposed, {}, interactive=True)


def deploy_when_requested(*, required: bool = False) -> None:
    """Install the CLI when run through the package launcher."""
    if required or os.environ.get("SETUP_3X_UI_DEPLOY_CLI") == "1":
        from setup3ui.deploy.release import deploy_cli

        deploy_cli(Path(__file__).resolve().parents[1])


def _managed_installation(default: Path) -> Path | None:
    from setup3ui.deploy.managed import managed_directory
    from setup3ui.panel.discovery import discover_panels

    if (default / "config.yml").is_file():
        return default
    for panel in discover_panels():
        if (
            not panel["rootless"] and panel["project"] == "3x-ui"
            and panel["service"] == "panel" and panel["compose_dir"]
        ):
            try:
                return managed_directory(Path(panel["compose_dir"]))
            except (OSError, ValueError):
                continue
    return None


def _install_summary(config: dict[str, Any]) -> None:
    from setup3ui.terminal import Terminal

    terminal = Terminal()
    terminal.heading("Review & apply")
    ports = port_plan(config)
    summary = {
        "Directory": str(config["install_dir"]),
        "HTTPS": config["https"].title(),
        "Panel": f"{config['panel_domain']}:{config['panel_port']}",
        "Subscriptions": f"{config['subscription_domain']}:{config['subscription_port']}",
        "ACME HTTP": str(ports["ACME HTTP"]),
    }
    role = config.get("role", "none")
    if role != "none":
        summary["Role"] = role
    if role != "none" or "xui_settings_file" in config:
        from setup3ui.panel.roles import load_role_inputs

        inputs = load_role_inputs(config)
        if inputs.xui_settings.get("subEnable") is False:
            summary["Subscriptions"] = "Disabled"
        if role == "transit":
            tags = [outbound["tag"] for outbound in inputs.outbounds]
            summary["Transit exits"] = ", ".join(tags) if tags else "Pending, client traffic blocked"
    if "Caddy HTTPS" in ports:
        summary["Caddy HTTPS"] = str(ports["Caddy HTTPS"])
    if config["reality"]:
        port = ports["TCP REALITY"]
        summary["TCP REALITY"] = f"Port {port}" if config["https"] == "certbot" else f"Backend port {port}"
    if config["direct_xhttp"]:
        if "Caddy XHTTP L4" in ports:
            summary["Caddy XHTTP L4"] = f"Port {ports['Caddy XHTTP L4']} → backend {ports['Direct XHTTP REALITY']}"
        else:
            summary["Direct XHTTP REALITY"] = f"Port {config['direct_xhttp_port']} · {config['direct_xhttp_path']}"
    for index, cdn in enumerate(config["cdn"], 1):
        summary[f"CDN {index} ({cdn['provider']})"] = f"{cdn['edge']} → {cdn['origin']}:{cdn['port']}{cdn['path']}"
    if config["reality"] or config["direct_xhttp"]:
        if "reality_sni_mode" in config:
            summary["REALITY SNI mode"] = config["reality_sni_mode"]
        if "REALITY local target" in ports:
            summary["REALITY local target"] = f"127.0.0.1:{ports['REALITY local target']}"
        summary["REALITY SNI"] = ", ".join(reality_sni_names(config))
        summary["REALITY target"] = reality_target_address(config)
    guard = config["nftguard"]
    summary["Scanner protection"] = (
        ("Dry run" if guard["dry_run"] else "Enforcing") if guard["enabled"] else "Disabled"
    )
    if "Role" in summary and guard["enabled"]:
        summary["VK/MAX/OK output"] = "Blocked" if guard["enable_vk_output"] else "Allowed"
    terminal.pairs(summary)
    if guard["enabled"] and not guard["dry_run"]:
        print("Check that the nftguard allowlist includes your management SSH address.")
    terminal.line()


@contextmanager
def _report_install_interrupt(path: Path) -> Iterator[None]:
    try:
        yield
    except KeyboardInterrupt:
        if path.is_file():
            raise KeyboardInterrupt("Run the same command to reopen the installation draft.") from None
        raise


def _interactive_install(args: argparse.Namespace, *, menu: bool, explicit_directory: bool) -> list[str]:
    from setup3ui.deploy.install import fresh_install_directory, install
    from setup3ui.deploy.managed import managed_directory, operation_lock
    from setup3ui.deploy.transit import TransitActivationTimeout
    from setup3ui.install_draft import Draft, InvalidDraft, draft_lock
    from setup3ui.interactive import Questions, ask_config, ask_reality_sni
    from setup3ui.terminal import Terminal

    if explicit_directory and not args.install_dir.is_absolute():
        raise ValueError("Enter an absolute installation directory.")
    with draft_lock() as path, _report_install_interrupt(path):
        try:
            draft = Draft.load(path)
        except InvalidDraft as exc:
            print(exc)
            if input("Start over and discard the unreadable draft? [y/N] ").strip().lower() not in {"y", "yes"}:
                return []
            path.unlink()
            draft = None
        if draft is not None:
            Terminal().heading("easy-3x-ui · Resume installation")
            while True:
                choice = input("Continue the unfinished installation? [Y/n] ").strip().lower()
                if choice in {"", "y", "yes", "continue"}:
                    break
                if choice in {"n", "no", "start over"}:
                    path.unlink()
                    draft = None
                    break
                print("Enter yes to continue or no to start over.")
        if draft is None:
            if menu:
                directory = _managed_installation(args.install_dir)
                if directory is not None:
                    commands = ("status", "backup", "restore", "reality-sni", "update", "test", "reset", "uninstall")
                    print(f"Manage 3x-ui. Commands: {', '.join(commands)}.")
                    action = input("Command [status]: ").strip() or "status"
                    if action not in commands:
                        raise ValueError("Choose one of the listed commands.")
                    return [action, "--install-dir", str(directory)]
            action = "restore" if args.backup_source else "install"
            if menu:
                Terminal().heading("easy-3x-ui · Installation")
                while True:
                    action = input(
                        "Start a fresh install, restore a backup, or discover/adopt an existing panel [install]: "
                    ).strip().lower() or "install"
                    if action in {"discover", "adopt"}:
                        return [action]
                    if action in {"install", "restore"}:
                        break
                    print("Choose install, restore, discover, or adopt.")
            draft = Draft(path, {"action": action})
            draft.save()

        answers = draft.answers
        if (
            explicit_directory and "install_dir" in answers
            and args.install_dir.resolve() != Path(answers["install_dir"])
        ):
            raise ValueError("The draft uses a different installation directory. Answer no to start over.")
        if args.backup_source and (
            answers["action"] != "restore"
            or ("backup_source" in answers and args.backup_source.resolve() != Path(answers["backup_source"]))
        ):
            raise ValueError("The draft uses a different backup source. Answer no to start over.")
        if draft.panel_installed:
            Terminal().heading("Finish CLI installation")
            with operation_lock():
                managed_directory(Path(answers["install_dir"]))
                print("The panel is installed. Finishing CLI installation.")
                deploy_when_requested(required=True)
                path.unlink()
            return []

        questions = Questions(draft)
        if "install_dir" in answers:
            directory = str(fresh_install_directory(Path(answers["install_dir"])))
        elif explicit_directory:
            directory = str(fresh_install_directory(args.install_dir))
            answers["install_dir"] = directory
            draft.save()
        else:
            questions.section("Installation directory")
            directory = questions.value(
                "install_dir", "Installation directory", str(args.install_dir),
                lambda value: str(fresh_install_directory(Path(value))),
            )
        source = None
        defaults: dict[str, Any] = {}
        if answers["action"] == "restore":
            source, defaults = _interactive_backup(draft, args.backup_source)

        while True:
            raw = ask_config(
                defaults | {"install_dir": directory}, choose_sni=False, questions=questions,
                select_role=source is None,
            )
            raw["install_dir"] = directory
            choose_sni = (
                source is None
                and (raw["reality"] or raw["direct_xhttp"])
                and (raw["role"] == "none" or (raw["role"] == "transit" and raw.get("reality_sni_mode") == "external"))
            )
            try:
                config = validate_config(raw, pending_sni=choose_sni, restoring=source is not None)
                if source is None:
                    _check_role_files(config)
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                if input("Review your answers? [Y/n] ").strip().lower() not in {"", "y", "yes"}:
                    return []
                draft.review()
                continue
            break
        if source is None and config["role"] != "none":
            if choose_sni:
                config.update(ask_reality_sni(config, questions=questions))
                config = validate_config(config)
                raw = dict(config)
            confirmed_config = _confirm_role_config(raw, config, draft)
            if confirmed_config is None:
                return []
            config = _resolve_install_sni(confirmed_config)
        else:
            if choose_sni:
                config.update(ask_reality_sni(config, questions=questions))
                config = validate_config(config)
            _install_summary(config)
            if input(f"Install with {config['https']}? [y/N] ").strip().lower() not in {"y", "yes"}:
                print("Install cancelled. Your answers are saved.")
                return []
        with operation_lock():
            activation_error = None
            try:
                install(config, port_plan(config), source=source, interactive=True)
            except TransitActivationTimeout as exc:
                activation_error = exc
            if os.environ.get("SETUP_3X_UI_DEPLOY_CLI") == "1":
                draft.panel_installed = True
                draft.save()
                deploy_when_requested()
            path.unlink()
            if activation_error is not None:
                raise activation_error
    return []


def _confirm_role_config(
    raw: dict[str, Any], base: dict[str, Any], draft: "Draft",
) -> dict[str, Any] | None:
    saved_path = draft.answers.get("node_overrides_file", "")
    path = saved_path
    while True:
        try:
            config = _role_overrides(raw, Path(path)) if path else base
        except (ValueError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            config = None
            prompt = "Choose another node overrides file? [e/N] "
        else:
            if path != saved_path:
                if path:
                    draft.answers["node_overrides_file"] = path
                else:
                    draft.answers.pop("node_overrides_file", None)
                draft.save()
                saved_path = path
            _install_summary(config)
            prompt = f"Install with {config['https']}? [y/N/e to load node overrides] "
        choice = input(prompt).strip().lower()
        if choice in {"e", "edit"}:
            entered = input("Node overrides YAML path (Enter to clear): ").strip()
            path = str(Path(entered).absolute()) if entered else ""
            continue
        if config is not None and choice in {"y", "yes"}:
            return config
        print("Install cancelled. Your answers are saved.")
        return None


def _role_overrides(raw: dict[str, Any], path: Path) -> dict[str, Any]:
    explicit = read_config_yaml(path)
    if not isinstance(explicit, dict):
        raise ValueError("The node overrides YAML must be a mapping.")
    if RUN_FIELDS.intersection(explicit) or any(
        field in explicit and explicit[field] != raw[field] for field in ("role", "install_dir")
    ):
        raise ValueError("Node overrides cannot change the role, installation directory, or operation.")
    config = validate_config(merge_config(raw, explicit))
    _check_role_files(config)
    return config


def _use_installed_settings(
    raw: object, current: dict[str, Any], config: dict[str, Any],
) -> dict[str, Any]:
    """Resolve generated paths and stable tags using the saved installation."""
    use_saved_paths(raw, current, config)
    if isinstance(raw, dict) and "nftguard" not in raw:
        config["nftguard"] = current["nftguard"]
    sni_fields = {"reality_sni_mode", "reality_sni", "reality_target", "reality_local_target_port"} | SNI_RUN_FIELDS
    if isinstance(raw, dict) and not sni_fields.intersection(raw):
        for field in ("reality_sni_mode", "reality_local_target_port", "reality_sni", "reality_target"):
            if field in current:
                config[field] = current[field]
            else:
                config.pop(field, None)
    for field in ("reality_tag", "direct_xhttp_tag"):
        saved = current.get(field)
        if saved and not re.fullmatch(r"xray-(?:tls|xhttp)-reality-\d+", saved):
            config.setdefault(field, saved)
    return validate_config(config)


def _resolve_install_sni(config: dict[str, Any]) -> dict[str, Any]:
    if not SNI_RUN_FIELDS.intersection(config):
        return config
    from setup3ui.host.reality import resolve_sni

    return resolve_sni(config)


def _interactive_backup(draft: "Draft", explicit_source: Path | None) -> tuple[Path, dict[str, Any]]:
    from setup3ui.interactive import Questions
    from setup3ui.panel.restore import backup_file

    def read(value: str) -> Path:
        if not value:
            raise ValueError("Enter the path to a backup database or backup directory.")
        try:
            source = Path(value).resolve()
            backup_file(source)
        except (OSError, RuntimeError) as exc:
            raise ValueError(f"Could not check the backup path {value}: {exc}") from exc
        return source

    questions = Questions(draft)
    if explicit_source and "backup_source" not in draft.answers:
        source = read(str(explicit_source))
        defaults = backup_defaults(source)
        draft.answers["backup_source"] = str(source)
        draft.save()
        return source, defaults
    while True:
        source = Path(questions.value(
            "backup_source", "Backup database path", validate=lambda value: str(read(value)),
        ))
        try:
            backup_file(source)
            return source, backup_defaults(source)
        except (OSError, ValueError) as exc:
            print(exc)
            draft.previous["backup_source"] = draft.answers.pop("backup_source")
            draft.save()


def _check_role_files(config: dict[str, Any]) -> None:
    """Check inputs and targets before a fresh installation or standalone validation."""
    from setup3ui.panel.roles import load_role_inputs, render_xray_template
    from setup3ui.panel.nodes import check_node_files

    check_node_files(config)
    inputs = load_role_inputs(config)
    if config["role"] != "none" and not (Path(config["install_dir"]) / "config.yml").is_file():
        render_xray_template(config, inputs)


def _client_command(argv: list[str], prog: str) -> None:
    from setup3ui.deploy.managed import managed_directory, operation_lock
    from setup3ui.deploy.reconfigure import _login
    from setup3ui.panel.clients import FLOW_CHOICES, prepare_client

    parser = argparse.ArgumentParser(prog=f"{prog} client", description="Manage VLESS clients.")
    commands = parser.add_subparsers(dest="command", required=True)
    add = commands.add_parser("add", help="Create a client or attach an existing client to more inbounds.")
    add.add_argument("--name", help="Client name shown in 3x-ui.")
    add.add_argument("--inbound", action="append", default=None, help="Repeat for each tag, or use all (default: all).")
    add.add_argument("--flow", choices=FLOW_CHOICES, help="Client flow. New clients default to xtls-rprx-vision.")
    add.add_argument("--export-outbound", type=Path, help="Write an Xray outbound to this absolute JSON path.")
    add.add_argument("--export-inbound", help="Tag of the selected inbound to export.")
    add.add_argument("--install-dir", type=Path, default=Path(str(DEFAULTS["install_dir"])))
    add.add_argument("--config", type=Path, help="YAML containing the current panel credentials.")
    add.add_argument("--non-interactive", action="store_true", help="Fail instead of prompting in a terminal.")
    args = parser.parse_args(argv)
    try:
        if args.export_outbound and (
            not args.export_outbound.is_absolute() or args.export_outbound.suffix != ".json"
            or not args.export_outbound.parent.is_dir()
        ):
            raise ValueError("--export-outbound requires an absolute JSON file path in an existing directory.")
        if args.export_inbound and not args.export_outbound:
            raise ValueError("--export-inbound requires --export-outbound.")
        can_prompt = sys.stdin.isatty() and not args.non_interactive
        client_name = args.name
        if not client_name:
            if not can_prompt:
                raise ValueError("Specify --name when adding a client non-interactively.")
            client_name = input("Client name: ").strip()
            if not client_name:
                raise ValueError("Client name is required.")
        inbounds = args.inbound or ["all"]
        with operation_lock():
            directory = managed_directory(args.install_dir)
            config = read_config(directory / "config.yml", False, installed=True)
            auth = read_config_yaml(args.config) if args.config else {}
            if not isinstance(auth, dict):
                raise ValueError("Authentication YAML must be a mapping.")
            api = _login(directory, config, auth, interactive=not args.non_interactive)
            prepare_client(
                api, config, client_name, inbounds,
                export_path=args.export_outbound, export_tag=args.export_inbound, flow=args.flow,
            ).apply(api)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Error: {exc}\n")


def _select_registered_node(api: Any, config: Mapping[str, Any], verb: str) -> tuple[str, str | None]:
    from setup3ui.panel.nodes import _node_rows, validate_node_name

    configured = {
        str(item["name"]): str(item.get("url") or "")
        for item in config.get("panel_nodes") or ()
        if isinstance(item, Mapping) and isinstance(item.get("name"), str)
    }
    names = [row["name"] for row in _node_rows(api) if isinstance(row.get("name"), str) and row["name"]]
    if not names:
        names = list(configured)
    if not names:
        raise ValueError("No direct nodes are registered on this panel.")
    for idx, item in enumerate(names, 1):
        suffix = f" ({configured[item]})" if item in configured and configured[item] else ""
        print(f"{idx}. {item}{suffix}")
    choice = input(f"Node number to {verb}: ").strip()
    if not choice.isdecimal() or not 1 <= int(choice) <= len(names):
        raise ValueError("Choose a node number from the list.")
    selected = validate_node_name(names[int(choice) - 1], "node")
    return selected, configured.get(selected) or None


def _node_command(argv: list[str], prog: str) -> None:
    from setup3ui.deploy.lifecycle import (
        add_panel_node,
        remove_panel_node,
        replace_panel_node,
        sync_panel_nodes,
    )
    from setup3ui.deploy.managed import managed_directory, operation_lock
    from setup3ui.deploy.reconfigure import _login
    from setup3ui.panel.exit_sync import (
        derive_node_name_from_url,
        resolve_remote_node_token,
        save_node_token_file,
        validate_exit_url,
    )
    from setup3ui.panel.nodes import node_options, read_token, validate_node_name

    parser = argparse.ArgumentParser(prog=f"{prog} node", description="Manage direct 3x-ui nodes.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("add", "Register one node and synchronize its own inbounds."),
        ("replace", "Replace an existing direct node registration (e.g., after reinstalling the node)."),
    ):
        sub = commands.add_parser(name, help=help_text)
        sub.add_argument("--name", help="Node name (defaults to host label on add).")
        sub.add_argument("--url", help="HTTPS address including the node's panel base path.")
        sub.add_argument("--token-file", type=Path, help="Absolute path to the node's private API token file.")
        sub.add_argument("--auth-file", type=Path, help="YAML containing remote admin_username and admin_password.")
        sub.add_argument("--inbound", action="append", default=None, help="Repeat local tags, or use all (default: all).")
        sub.add_argument("--allow-private-address", action="store_true")
        if name == "replace":
            sub.add_argument(
                "--no-reattach-clients", action="store_true",
                help="Skip re-attaching existing clients to replaced node inbounds.",
            )
            sub.add_argument("--yes", action="store_true", help="Confirm node replacement without prompting.")
        sub.add_argument("--install-dir", type=Path, default=Path(str(DEFAULTS["install_dir"])))
        sub.add_argument("--config", type=Path, help="YAML containing the central panel credentials.")
        sub.add_argument("--non-interactive", action="store_true", help="Fail instead of prompting in a terminal.")

    ls = commands.add_parser("list", help="List direct nodes configured on this central panel.")
    ls.add_argument("--install-dir", type=Path, default=Path(str(DEFAULTS["install_dir"])))
    ls.add_argument("--json", action="store_true", help="Print configured nodes as JSON.")

    remove = commands.add_parser("remove", help="Remove a direct node and its synced inbounds.")
    remove.add_argument("--name", help="Node name to remove.")
    remove.add_argument("--yes", action="store_true", help="Confirm node removal without prompting.")
    remove.add_argument("--install-dir", type=Path, default=Path(str(DEFAULTS["install_dir"])))
    remove.add_argument("--config", type=Path, help="YAML containing the central panel credentials.")
    remove.add_argument("--non-interactive", action="store_true", help="Fail instead of prompting in a terminal.")

    sync_cmd = commands.add_parser("sync", help="Synchronize registered nodes and reconcile their subscription Hosts.")
    sync_cmd.add_argument("--name", help="Optional node name to sync (defaults to all panel_nodes).")
    sync_cmd.add_argument("--install-dir", type=Path, default=Path(str(DEFAULTS["install_dir"])))
    sync_cmd.add_argument("--config", type=Path, help="YAML containing the central panel credentials.")
    sync_cmd.add_argument("--non-interactive", action="store_true", help="Fail instead of prompting in a terminal.")

    args = parser.parse_args(argv)
    try:
        with operation_lock():
            directory = managed_directory(args.install_dir)
            config = read_config(directory / "config.yml", False, installed=True)
            if config["role"] != "panel":
                raise ValueError("Manage nodes on the installation with role: panel.")
            if args.command == "list":
                panel_nodes = list(config.get("panel_nodes") or ())
                if args.json:
                    print(json.dumps(panel_nodes, indent=2, ensure_ascii=False))
                elif not panel_nodes:
                    print("No nodes configured.")
                else:
                    for item in panel_nodes:
                        inbounds_label = ", ".join(item.get("inbounds") or ["all"])
                        print(f"{item['name']} | {item['url']} | {inbounds_label} | {item['token_file']}")
                return

            can_prompt = sys.stdin.isatty() and not args.non_interactive
            auth = read_config_yaml(args.config) if args.config else {}
            if not isinstance(auth, dict):
                raise ValueError("Authentication YAML must be a mapping.")
            api = _login(directory, config, auth, interactive=not args.non_interactive)

            if args.command == "sync":
                node_name = validate_node_name(args.name, "node") if args.name else None
                sync_panel_nodes(directory, config, api, name=node_name)
                return

            if args.command == "remove":
                if args.name:
                    node_name = validate_node_name(args.name, "node")
                else:
                    if not can_prompt:
                        raise ValueError("Specify --name when removing a node non-interactively.")
                    node_name, _ = _select_registered_node(api, config, "remove")
                remove_panel_node(
                    directory, config, api, node_name, interactive=can_prompt, confirmed=args.yes,
                )
                return

            # add or replace
            if args.token_file and args.auth_file:
                raise ValueError("Pass either --token-file or --auth-file, not both.")
            hint_url: str | None = None
            node_name: str | None = validate_node_name(args.name, "node") if args.name else None
            if args.command == "replace":
                if node_name is None:
                    if not can_prompt:
                        raise ValueError("Specify --name when replacing a node non-interactively.")
                    node_name, hint_url = _select_registered_node(api, config, "replace")
                else:
                    for item in config.get("panel_nodes") or ():
                        if isinstance(item, Mapping) and item.get("name") == node_name:
                            hint_url = str(item.get("url") or "") or None
                            break

            raw_url = args.url
            if not raw_url:
                if not can_prompt:
                    raise ValueError("Specify --url when running non-interactively.")
                prompt = f"New node panel URL [{hint_url}]: " if hint_url else "Node panel URL: "
                raw_url = input(prompt).strip() or (hint_url or "")
                if not raw_url:
                    raise ValueError("Node panel URL is required.")

            if args.command == "add" and node_name is None:
                default_name = derive_node_name_from_url(raw_url)
                if can_prompt:
                    entered = input(f"Node name [{default_name}]: ").strip()
                    node_name = validate_node_name(entered or default_name, "node")
                else:
                    node_name = validate_node_name(default_name, "node")
            assert node_name is not None

            inbounds = args.inbound or ["all"]
            if args.token_file:
                token_path = str(args.token_file)
                normalized_url = raw_url
            else:
                normalized_url = validate_exit_url(raw_url, allow_private_address=args.allow_private_address)
                token, _ = resolve_remote_node_token(
                    normalized_url,
                    token_file=None,
                    auth_file=args.auth_file,
                    interactive=can_prompt,
                    read_token_fn=read_token,
                    read_yaml_fn=read_config_yaml,
                )
                token_path = str(save_node_token_file(directory, node_name, token))

            options = node_options({
                "name": node_name,
                "url": normalized_url,
                "token_file": token_path,
                "inbounds": inbounds,
                "allow_private_address": args.allow_private_address,
            }, "node")
            if args.command == "add":
                add_panel_node(directory, config, api, options)
            else:
                replace_panel_node(
                    directory, config, api, options, interactive=can_prompt, confirmed=args.yes,
                    reattach_clients=not args.no_reattach_clients,
                )
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Error: {exc}\n")


def _exit_command(argv: list[str], prog: str) -> None:
    from copy import deepcopy
    from setup3ui.deploy.managed import managed_directory, operation_lock
    from setup3ui.deploy.reconfigure import apply_config
    from setup3ui.panel.exit_sync import (
        allocate_pinned_ports,
        fetch_exit_outbounds_interactive,
        list_transit_exits,
        preserve_pinned_ports,
        resolve_exit_target,
        validate_exit_url,
        write_exit_outbounds,
    )
    from setup3ui.panel.nodes import read_token

    parser = argparse.ArgumentParser(prog=f"{prog} exit", description="Manage transit exit nodes.")
    commands = parser.add_subparsers(dest="command", required=True)

    add = commands.add_parser("add", help="Connect an exit node via its panel URL and apply transit config.")
    add.add_argument("--url", help="HTTPS address including the exit node's panel base path.")
    add.add_argument("--token-file", type=Path, help="Private file containing the exit node's Node API token.")
    add.add_argument("--auth-file", type=Path, help="YAML containing exit admin_username and admin_password.")
    add.add_argument("--allow-private-address", action="store_true")
    add.add_argument("--install-dir", type=Path, default=Path(str(DEFAULTS["install_dir"])))
    add.add_argument("--config", type=Path, help="YAML containing the local transit panel credentials.")
    add.add_argument("--non-interactive", action="store_true", help="Fail instead of prompting in a terminal.")
    add.add_argument("--force-role-conflicts", action="store_true", help="Replace conflicting settings managed by the role.")

    ls = commands.add_parser("list", help="List configured exit nodes on this transit installation.")
    ls.add_argument("--install-dir", type=Path, default=Path(str(DEFAULTS["install_dir"])))
    ls.add_argument("--json", action="store_true", help="Print configured exits as JSON.")

    rm = commands.add_parser("remove", help="Disconnect an exit node from this transit installation.")
    rm.add_argument("--name", help="Exit short name (slug), domain, or outbound tag.")
    rm.add_argument("--yes", action="store_true", help="Confirm exit removal without prompting.")
    rm.add_argument("--install-dir", type=Path, default=Path(str(DEFAULTS["install_dir"])))
    rm.add_argument("--config", type=Path, help="YAML containing the local transit panel credentials.")
    rm.add_argument("--non-interactive", action="store_true", help="Fail instead of prompting in a terminal.")
    rm.add_argument("--force-role-conflicts", action="store_true", help="Replace conflicting settings managed by the role.")

    args = parser.parse_args(argv)
    try:
        with operation_lock():
            directory = managed_directory(args.install_dir)
            current = read_config(directory / "config.yml", False, installed=True)
            if current.get("role") != "transit":
                raise ValueError("Manage exit nodes on an installation with role: transit.")
            if args.command == "list":
                exits = list_transit_exits(current)
                if args.json:
                    print(json.dumps(exits, indent=2, ensure_ascii=False))
                elif not exits:
                    print("No exit nodes configured.")
                else:
                    for item in exits:
                        routes = "direct + warp" if item["warp_tag"] else "direct"
                        ports = (
                            f"tcp={item['tcp_port']}, xhttp={item['xhttp_port']}"
                            if item["tcp_port"] is not None
                            else "shared"
                        )
                        print(f"{item['slug']} | {item['address'] or item['outbound_tag']} | {routes} | {ports}")
                return

            can_prompt = sys.stdin.isatty() and not args.non_interactive
            auth = read_config_yaml(args.config) if args.config else {}
            if not isinstance(auth, dict):
                raise ValueError("Authentication YAML must be a mapping.")

            if args.command == "add":
                raw_url = args.url
                if not raw_url:
                    if not can_prompt:
                        raise ValueError("Specify --url when running non-interactively.")
                    raw_url = input("Exit panel URL: ").strip()
                    if not raw_url:
                        raise ValueError("Exit panel URL is required.")
                url = validate_exit_url(raw_url, allow_private_address=args.allow_private_address)
                _, transit_ob, warp_ob = fetch_exit_outbounds_interactive(
                    url,
                    token_file=args.token_file,
                    auth_file=args.auth_file,
                    read_token_fn=read_token,
                    read_yaml_fn=read_config_yaml,
                    interactive=can_prompt,
                )
                t_path, w_path = write_exit_outbounds(directory / "outbounds", transit_ob, warp_ob)
                desired = deepcopy(dict(current))
                transit = dict(desired.get("transit") or {})
                outbound_files = list(transit.get("outbound_files") or ())
                is_new = str(t_path) not in outbound_files
                if is_new:
                    outbound_files.append(str(t_path))
                transit["outbound_files"] = outbound_files
                transit["allow_pending_exits"] = False
                warp_files = list(transit.get("warp_outbound_files") or ())
                if w_path is not None and str(w_path) not in warp_files:
                    warp_files.append(str(w_path))
                if warp_files:
                    transit["warp_outbound_files"] = warp_files
                    desired["warp_inbound"] = True
                desired["transit"] = transit
                if is_new:
                    desired = allocate_pinned_ports(current, desired, transit_ob["tag"])
                desired = validate_config(desired)
                apply_config(
                    directory,
                    current,
                    desired,
                    auth,
                    interactive=not args.non_interactive,
                    force_role_conflicts=args.force_role_conflicts,
                )
                return

            exits = list_transit_exits(current)
            if not exits:
                raise ValueError("No exit nodes are configured on this transit installation.")
            if args.name:
                target = resolve_exit_target(current, args.name)
            else:
                if not can_prompt:
                    raise ValueError("Specify --name when removing an exit non-interactively.")
                for idx, item in enumerate(exits, 1):
                    print(f"{idx}. {item['slug']} ({item['address'] or item['outbound_tag']})")
                choice = input("Exit number to remove: ").strip()
                if not choice.isdecimal() or not 1 <= int(choice) <= len(exits):
                    raise ValueError("Choose an exit number from the list.")
                target = exits[int(choice) - 1]
            if not args.yes:
                if not can_prompt:
                    raise ValueError("Removing an exit requires confirmation. Use --yes to confirm.")
                reply = input(
                    f"Back up transit and remove exit {target['slug']} ({target['address'] or target['outbound_tag']})? [y/N] "
                ).strip().lower()
                if reply not in {"y", "yes"}:
                    print("Exit removal cancelled.")
                    return

            desired = deepcopy(dict(current))
            transit = dict(desired.get("transit") or {})
            transit["outbound_files"] = [p for p in transit.get("outbound_files") or () if p != target["outbound_file"]]
            if target["warp_file"]:
                transit["warp_outbound_files"] = [
                    p for p in transit.get("warp_outbound_files") or () if p != target["warp_file"]
                ]
            if not transit["outbound_files"]:
                transit["allow_pending_exits"] = True
            if not transit.get("warp_outbound_files"):
                desired["warp_inbound"] = False
                for key in (
                    "warp_domain",
                    "warp_backend_port",
                    "warp_local_target_port",
                    "warp_remark",
                    "warp_tag",
                    "warp_address",
                ):
                    desired.pop(key, None)
            desired["transit"] = transit
            desired = preserve_pinned_ports(current, desired)
            if isinstance(desired.get("pinned_exits"), list) and target["outbound_tag"]:
                desired["pinned_exits"] = [
                    item for item in desired["pinned_exits"] if item.get("exit") != target["outbound_tag"]
                ]
                if not desired["pinned_exits"]:
                    desired.pop("pinned_exits", None)
            desired = validate_config(desired)
            apply_config(
                directory,
                current,
                desired,
                auth,
                interactive=not args.non_interactive,
                force_role_conflicts=args.force_role_conflicts,
                allow_remove_pinned=True,
            )
            outbounds_dir = (directory / "outbounds").resolve()
            referenced = set(transit["outbound_files"]) | set(transit.get("warp_outbound_files") or ())
            for removed_path in (target["outbound_file"], target["warp_file"]):
                if not removed_path or removed_path in referenced:
                    continue
                candidate = Path(removed_path)
                try:
                    if candidate.resolve().parent == outbounds_dir:
                        candidate.unlink(missing_ok=True)
                except OSError:
                    pass
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Error: {exc}\n")


def _build_cdn_parser(prog: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=f"{prog} cdn", description="Manage CDN XHTTP backends.")
    commands = parser.add_subparsers(dest="command", required=True)

    add = commands.add_parser("add", help="Add a CDN XHTTP backend and apply configuration.")
    add.add_argument("--provider", choices=CDN_PROVIDERS, help="CDN provider template.")
    add.add_argument("--edge", help="Public CDN domain (FQDN).")
    add.add_argument("--origin", help="VPS origin domain (defaults to node.<domain>).")
    add.add_argument("--path", help="XHTTP path or 'generate' (defaults to generate).")
    add.add_argument("--port", type=int, help="Local Xray listener port (defaults to next free port >= 8080).")
    add.add_argument("--remark", help="Inbound remark override.")
    add.add_argument("--install-dir", type=Path, default=Path(str(DEFAULTS["install_dir"])))
    add.add_argument("--config", type=Path, help="YAML containing the local panel credentials.")
    add.add_argument("--non-interactive", action="store_true", help="Fail instead of prompting in a terminal.")
    add.add_argument("--force-role-conflicts", action="store_true", help="Replace conflicting settings managed by the role.")

    ls = commands.add_parser("list", help="List configured CDN backends.")
    ls.add_argument("--install-dir", type=Path, default=Path(str(DEFAULTS["install_dir"])))
    ls.add_argument("--json", action="store_true", help="Print configured CDN backends as JSON.")

    rm = commands.add_parser("remove", help="Remove a CDN XHTTP backend from this installation.")
    rm.add_argument("--edge", help="Public CDN domain to remove.")
    rm.add_argument("--port", type=int, help="Local Xray port of the CDN backend to remove.")
    rm.add_argument("--yes", action="store_true", help="Confirm CDN removal without prompting.")
    rm.add_argument("--install-dir", type=Path, default=Path(str(DEFAULTS["install_dir"])))
    rm.add_argument("--config", type=Path, help="YAML containing the local panel credentials.")
    rm.add_argument("--non-interactive", action="store_true", help="Fail instead of prompting in a terminal.")
    rm.add_argument("--force-role-conflicts", action="store_true", help="Replace conflicting settings managed by the role.")
    return parser


def _prompt_cdn_add(
    args: argparse.Namespace,
    current: Mapping[str, Any],
    *,
    can_prompt: bool,
) -> dict[str, Any]:
    from setup3ui.panel.cdn import allocate_cdn_port, build_added_cdn_config

    providers_hint = format_cdn_providers()
    provider = args.provider
    if not provider:
        if not can_prompt:
            raise ValueError("Specify --provider when adding a CDN non-interactively.")
        provider = input(f"Provider ({providers_hint}): ").strip().lower()
        if provider not in CDN_PROVIDERS:
            raise ValueError(f"Choose {providers_hint}.")

    edge = args.edge
    if not edge:
        if not can_prompt:
            raise ValueError("Specify --edge when adding a CDN non-interactively.")
        edge = input("Public CDN domain: ").strip()
        if not edge:
            raise ValueError("Public CDN domain is required.")

    default_origin = str(current.get("origin_domain") or "")
    origin = args.origin
    if origin is None:
        if can_prompt:
            prompt = f"Origin domain [{default_origin}]: " if default_origin else "Origin domain: "
            origin = input(prompt).strip() or default_origin
        else:
            origin = default_origin
    if not origin:
        raise ValueError("Specify --origin when origin_domain is not configured.")

    path = args.path
    if path is None:
        path = (input("XHTTP path [generate]: ").strip() or "generate") if can_prompt else "generate"

    port = args.port
    if port is None:
        suggested_port = allocate_cdn_port(current)
        if can_prompt:
            raw_port = input(f"Local XHTTP port [{suggested_port}]: ").strip()
            if raw_port:
                if not raw_port.isdecimal() or not 1 <= int(raw_port) <= 65535:
                    raise ValueError("CDN port must be a port between 1 and 65535.")
                port = int(raw_port)
            else:
                port = suggested_port
        else:
            port = suggested_port

    return build_added_cdn_config(
        current,
        provider=provider,
        edge=edge,
        origin=origin,
        path=path,
        port=port,
        remark=args.remark,
    )


def _select_cdn_remove(
    args: argparse.Namespace,
    current: Mapping[str, Any],
    *,
    can_prompt: bool,
) -> dict[str, Any] | None:
    from setup3ui.panel.cdn import list_cdns, resolve_cdn_target

    items = list_cdns(current)
    if not items:
        raise ValueError("No CDN backends are configured on this installation.")
    if args.edge is not None or args.port is not None:
        target = dict(resolve_cdn_target(current, edge=args.edge, port=args.port))
    else:
        if not can_prompt:
            raise ValueError("Specify --edge or --port when removing a CDN non-interactively.")
        for idx, item in enumerate(items, 1):
            print(f"{idx}. {item['provider']} | {item['edge']} -> {item['origin']}:{item['port']}{item['path']}")
        choice = input("CDN number to remove: ").strip()
        if not choice.isdecimal() or not 1 <= int(choice) <= len(items):
            raise ValueError("Choose a CDN number from the list.")
        target = dict(items[int(choice) - 1])
    if not args.yes:
        if not can_prompt:
            raise ValueError("Removing a CDN requires confirmation. Use --yes to confirm.")
        reply = input(
            f"Back up installation and remove CDN {target['provider']} ({target['edge']}:{target['port']})? [y/N] "
        ).strip().lower()
        if reply not in {"y", "yes"}:
            print("CDN removal cancelled.")
            return None
    return target


def _cdn_command(argv: list[str], prog: str) -> None:
    from setup3ui.deploy.managed import managed_directory, operation_lock
    from setup3ui.deploy.reconfigure import apply_config
    from setup3ui.panel.cdn import build_removed_cdn_config, list_cdns, validate_cdn_role

    parser = _build_cdn_parser(prog)
    args = parser.parse_args(argv)
    try:
        with operation_lock():
            directory = managed_directory(args.install_dir)
            current = read_config(directory / "config.yml", False, installed=True)
            validate_cdn_role(current)
            if args.command == "list":
                items = list_cdns(current)
                if args.json:
                    print(json.dumps(items, indent=2, ensure_ascii=False))
                elif not items:
                    print("No CDN backends configured.")
                else:
                    for item in items:
                        print(f"{item['provider']} | {item['edge']} -> {item['origin']}:{item['port']}{item['path']} | {item['remark']}")
                return

            can_prompt = sys.stdin.isatty() and not args.non_interactive
            auth = read_config_yaml(args.config) if args.config else {}
            if not isinstance(auth, dict):
                raise ValueError("Authentication YAML must be a mapping.")

            if args.command == "add":
                desired = _prompt_cdn_add(args, current, can_prompt=can_prompt)
                apply_config(
                    directory,
                    current,
                    desired,
                    auth,
                    interactive=not args.non_interactive,
                    force_role_conflicts=args.force_role_conflicts,
                )
                return

            target = _select_cdn_remove(args, current, can_prompt=can_prompt)
            if target is None:
                return
            desired = build_removed_cdn_config(current, target["port"])
            apply_config(
                directory,
                current,
                desired,
                auth,
                interactive=not args.non_interactive,
                force_role_conflicts=args.force_role_conflicts,
                allow_remove_cdn=True,
            )
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Error: {exc}\n")


def main(argv: list[str] | None = None) -> None:
    """Parse command arguments and run the selected setup step."""
    parser = argparse.ArgumentParser(
        description="Validate settings, check the host, or print Compose.",
        epilog="Use 'client add --help' for clients, 'node --help' for direct nodes, 'exit --help' for transit exits, or 'cdn --help' for CDN backends.",
    )
    raw_args = sys.argv[1:] if argv is None else argv
    if raw_args[:1] == ["client"]:
        _client_command(raw_args[1:], parser.prog)
        return
    if raw_args[:1] == ["node"]:
        _node_command(raw_args[1:], parser.prog)
        return
    if raw_args[:1] == ["exit"]:
        _exit_command(raw_args[1:], parser.prog)
        return
    if raw_args[:1] == ["cdn"]:
        _cdn_command(raw_args[1:], parser.prog)
        return
    parser.add_argument(
        "action",
        nargs="?",
        choices=(
            "validate",
            "install",
            "prepare-docker",
            "preflight",
            "render",
            "render-compose",
            "render-caddy",
            "issue-cert",
            "configure-panel-tls",
            "install-renewal",
            "renew-cert",
            "status",
            "backup",
            "restore",
            "reality-sni",
            "discover",
            "adopt",
            "update",
            "uninstall",
            "reset",
            "test",
        ),
        default="install",
    )
    parser.add_argument("--config", type=Path)
    parser.add_argument("--from", dest="backup_source", type=Path, help="3x-ui database or backup directory.")
    parser.add_argument("--yes", action="store_true", help="Confirm an operation that replaces data.")
    parser.add_argument(
        "--component", choices=("panel", "caddy", "certbot", "installer"), help="Update only this component."
    )
    parser.add_argument("--installer-source", help="Installer archive path or HTTPS URL.")
    parser.add_argument("--sha256", help="SHA-256 of an installer archive.")
    parser.add_argument("--rotate-token", action="store_true", help="Replace a node token during update.")
    parser.add_argument("--token-name", default="setup-3x-ui", help="Name of the node token to replace.")
    parser.add_argument("--purge-data", action="store_true", help="Remove stored data during uninstall.")
    parser.add_argument("--link-file", type=Path, help="File with VLESS links or an HTTPS subscription URL.")
    parser.add_argument("--resource", action="append", default=[], help="HTTPS resource to check with test.")
    parser.add_argument("--xray", default="xray", help="Path to the Xray client binary.")
    parser.add_argument("--download-xray", action="store_true", help="Get a temporary official Xray binary if needed.")
    parser.add_argument("--json", action="store_true", help="Print test results as JSON.")
    parser.add_argument("--install-dir", type=Path, default=Path(str(DEFAULTS["install_dir"])))
    parser.add_argument("--docker-user", help="Linux user to add to the docker group during prepare-docker.")
    parser.add_argument("--force", action="store_true", help="Ignore unknown YAML fields.")
    parser.add_argument(
        "--force-role-conflicts", action="store_true", help="Replace conflicting settings managed by the role.",
    )
    parser.add_argument("--non-interactive", action="store_true", help="Fail instead of prompting in a terminal.")
    args = parser.parse_args(raw_args)
    try:
        can_prompt = sys.stdin.isatty() and not args.non_interactive
        explicit_directory = any(arg == "--install-dir" or arg.startswith("--install-dir=") for arg in raw_args)
        if args.action == "install" and args.config is None and can_prompt:
            if args.docker_user:
                parser.error("--docker-user requires prepare-docker.")
            followup = _interactive_install(args, menu=not raw_args, explicit_directory=explicit_directory)
            if followup:
                main(followup)
            return
        if args.action == "reality-sni":
            if args.config or not can_prompt:
                raise ValueError("Run reality-sni in a terminal, or use install --config for YAML.")
            change_reality_sni(args.install_dir)
            return
        if args.action == "install" and args.config:
            raw = read_config_yaml(args.config)
            if not isinstance(raw, dict):
                raise ValueError("The YAML config must be a mapping.")
            action, source, confirmed = _run_options(raw)
            args.action = action
            args.backup_source = args.backup_source or source
            args.yes = args.yes or confirmed
            if (action != "install" or args.backup_source) and SNI_RUN_FIELDS.intersection(raw):
                raise ValueError("Run REALITY SNI selection separately after restoring or resetting.")
            if (
                action in ("restore", "reset")
                and "install_dir" in raw
                and not explicit_directory
            ):
                directory = raw["install_dir"]
                if not isinstance(directory, str) or not Path(directory).is_absolute():
                    raise ValueError("install_dir must be an absolute path.")
                args.install_dir = Path(directory)
        if args.action == "discover":
            from setup3ui.panel.discovery import discover_panels, show_panels

            show_panels(discover_panels())
            return
        if args.action == "prepare-docker":
            from setup3ui.host.docker import prepare_docker

            config = read_config(args.config, args.force) if args.config else {}
            prepare_docker(args.docker_user or config.get("docker_user"))
            return
        if args.action == "test":
            from setup3ui.diagnostics.connections import test_connections

            config_path = args.config or args.install_dir / "config.yml"
            try:
                test_config = read_config(config_path, args.force) if args.config or config_path.is_file() else None
            except PermissionError:
                if args.config:
                    raise
                test_config = None
            test_connections(
                test_config, args.link_file, args.resource, args.xray, args.json,
                download=args.download_xray, non_interactive=args.non_interactive,
            )
            return
        if args.action == "update" and (args.component == "installer" or args.installer_source):
            from setup3ui.deploy.managed import operation_lock
            from setup3ui.deploy.updater import update_installer

            with operation_lock():
                if args.installer_source:
                    update_installer(args.installer_source, args.sha256)
                elif os.environ.get("SETUP_3X_UI_DEPLOY_CLI") == "1":
                    deploy_when_requested()
                    print("Installer files updated.")
                else:
                    raise ValueError("Run 'install.sh update --component installer' or pass --installer-source.")
            if args.component == "installer":
                return
        if args.action in ("status", "backup", "restore", "update", "uninstall", "reset"):
            from setup3ui.deploy.managed import (
                backup_installation,
                managed_directory,
                operation_lock,
                show_status,
            )

            directory = args.install_dir if args.action == "uninstall" else managed_directory(args.install_dir)
            if args.action == "backup":
                with operation_lock():
                    print(f"Backup: {backup_installation(directory)}")
            elif args.action == "status":
                show_status(directory, read_config(directory / "config.yml", False, installed=True)["https"])
            elif args.action == "restore":
                restore(directory, args.backup_source, args.yes, interactive=can_prompt)
            elif args.action == "update":
                from setup3ui.deploy.lifecycle import rotate_token, update

                if args.rotate_token:
                    print("Replacing a token invalidates the previous token with this name.")
                    if not args.yes and (
                        not can_prompt or input("Replace the token? [y/N] ").strip().lower() not in {"y", "yes"}
                    ):
                        raise ValueError("Token replacement was not confirmed.")
                    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", args.token_name):
                        raise ValueError("Invalid token name.")
                with operation_lock():
                    config = read_config(directory / "config.yml", False, installed=True)
                    update(directory, config, args.component)
                    if args.rotate_token:
                        rotate_token(directory, config, args.token_name)
            elif args.action == "reset":
                from setup3ui.deploy.lifecycle import reset

                if not args.yes and (
                    not can_prompt
                    or input("Back up and reset the database and token? [y/N] ").strip().lower() not in {"y", "yes"}
                ):
                    raise ValueError("Database reset was not confirmed.")
                auth = read_config_yaml(args.config) if args.config else {}
                if not isinstance(auth, dict):
                    raise ValueError("Authentication YAML must be a mapping.")
                with operation_lock():
                    reset(directory, read_config(directory / "config.yml", False, installed=True), auth, interactive=not args.non_interactive)
            else:
                from setup3ui.deploy.lifecycle import uninstall

                print(f"Uninstall paths are under {directory}.")
                if (
                    args.purge_data
                    and not args.yes
                    and (not can_prompt or input("Type DELETE to remove saved data: ") != "DELETE")
                ):
                    raise ValueError("Data removal was not confirmed.")
                with operation_lock():
                    directory = managed_directory(directory, allow_country_cache_only=args.purge_data)
                    uninstall(directory, purge=args.purge_data)
            return
        if args.config is None and (args.action != "adopt" or not can_prompt):
            parser.error(f"{args.action} requires --config.")
        if args.docker_user:
            parser.error("--docker-user requires prepare-docker.")
        defaults = backup_defaults(args.backup_source) if args.action == "install" and args.backup_source else {}
        if args.config is None:
            from setup3ui.interactive import ask_config

            config = validate_config(ask_config(choose_sni=False))
            _install_summary(config)
            if input(f"Install with {config['https']}? [y/N] ").strip().lower() not in {"y", "yes"}:
                print("Install cancelled.")
                return
        elif defaults:
            raw = read_config_yaml(args.config)
            if not isinstance(raw, dict):
                raise ValueError("The YAML config must be a mapping.")
            config = validate_config(merge_config(defaults, raw), args.force, restoring=True)
        else:
            config = (
                read_config(args.config, args.force, restoring=True)
                if args.action == "install" and args.backup_source
                else read_config(args.config, args.force)
            )
        if args.action in {"validate", "install"} and not args.backup_source:
            _check_role_files(config)
        elif args.action == "install" and "xui_settings_file" in config:
            from setup3ui.panel.xui_settings import read_xui_settings

            read_xui_settings(Path(config["xui_settings_file"]))
        if args.action == "adopt" and SNI_RUN_FIELDS.intersection(config):
            raise ValueError("Run REALITY SNI selection separately after adoption.")
        if args.action == "install":
            from setup3ui.deploy.reconfigure import check_same_role

            if not args.backup_source:
                saved = Path(config["install_dir"]) / "config.yml"
                if saved.is_file():
                    check_same_role(read_config(saved, False, installed=True), config)
            config = _resolve_install_sni(config)
        if args.action == "render":
            from setup3ui.panel.roles import load_role_inputs, render_xray_template

            directory = Path(config["install_dir"])
            saved = directory / "config.yml"
            if saved.is_file():
                from setup3ui.deploy.reconfigure import check_same_role
                from setup3ui.deploy.role_apply import render_live_role

                current = read_config(saved, False, installed=True)
                check_same_role(current, config)
                config = _use_installed_settings(read_config_yaml(args.config), current, config)
                template = render_live_role(
                    directory, config, load_role_inputs(config), force=args.force_role_conflicts,
                )
            else:
                template = render_xray_template(config, load_role_inputs(config))
            print(json.dumps(template, indent=2))
            return
        if args.action == "render-compose":
            from setup3ui.deploy.compose import render_compose

            print(render_compose(config), end="")
            return
        if args.action == "render-caddy":
            from setup3ui.deploy.caddy import render_caddy

            if config["https"] != "caddy":
                raise ValueError("render-caddy requires https: caddy.")
            if config.get("reality_sni_auto"):
                raise ValueError("Use a config with a resolved REALITY SNI to render Caddy.")
            print(render_caddy(config), end="")
            return
        if args.action == "issue-cert":
            from setup3ui.certificates.acme import issue_certificate

            if config["https"] != "certbot":
                raise ValueError("issue-cert requires https: certbot.")
            chain, key = issue_certificate(
                Path(config["install_dir"]), config["panel_domain"], config["subscription_domain"], config["email"]
            )
            print(f"Certificate: {chain}\nPrivate key file: {key}")
            return
        if args.action in ("install-renewal", "renew-cert"):
            from setup3ui.certificates.renewal import (
                install_renewal_timer,
                renew_certificate,
            )

            if config["https"] != "certbot":
                raise ValueError(f"{args.action} requires https: certbot.")
            install_dir, domain = Path(config["install_dir"]), config["panel_domain"]
            if args.action == "install-renewal":
                install_renewal_timer(install_dir, domain)
            elif renew_certificate(install_dir, domain):
                print("Panel restarted with the renewed certificate.")
            return
        if args.action == "configure-panel-tls":
            from setup3ui.panel.tls import configure_panel_tls

            if config["https"] != "certbot":
                raise ValueError("configure-panel-tls requires https: certbot.")
            panel_url, subscription_url, backup = configure_panel_tls(
                Path(config["install_dir"]),
                config["panel_domain"],
                config["panel_port"],
                config["subscription_domain"],
                config["subscription_port"],
            )
            if backup:
                print(f"Database backup: {backup}")
            print(f"Panel: {panel_url}\nSubscription base URL: {subscription_url}")
            return
        ports = port_plan(config)
        if args.action == "adopt":
            from setup3ui.deploy.adoption import adopt
            from setup3ui.deploy.managed import operation_lock

            if not args.yes and (
                not can_prompt
                or input("Back up and replace the old Compose deployment? [y/N] ").strip().lower() not in {"yes", "y"}
            ):
                raise ValueError("Adoption was not confirmed.")
            with operation_lock():
                adopt(config, ports)
                deploy_when_requested()
            return
        if args.action == "install":
            from setup3ui.deploy.install import install
            from setup3ui.deploy.managed import operation_lock
            from setup3ui.deploy.transit import TransitActivationTimeout

            with operation_lock():
                local_config = Path(config["install_dir"]) / "config.yml"
                if local_config.is_file():
                    current = read_config(local_config, False, installed=True)
                    if args.backup_source:
                        raise ValueError("Use restore to replace a database in an existing installation.")
                    incoming = read_config_yaml(args.config) if args.config else None
                    config = _use_installed_settings(incoming, current, config)
                    comparable = {key: value for key, value in config.items() if key not in AUTH_FIELDS}
                    if current != comparable or config["role"] != "none" or "xui_settings_file" in config:
                        from setup3ui.deploy.managed import managed_directory
                        from setup3ui.deploy.reconfigure import apply_config

                        auth = {key: value for key, value in config.items() if key in AUTH_FIELDS}
                        options = {"interactive": not args.non_interactive}
                        if args.force_role_conflicts:
                            options["force_role_conflicts"] = True
                        apply_config(
                            managed_directory(local_config.parent),
                            current,
                            comparable,
                            auth,
                            **options,
                        )
                    else:
                        print("Settings already match.")
                else:
                    try:
                        install(config, ports, source=args.backup_source, interactive=not args.non_interactive)
                    except TransitActivationTimeout:
                        deploy_when_requested()
                        raise
                deploy_when_requested()
            return
        if args.action == "preflight":
            from setup3ui.host.preflight import check_host

            check_host(ports)
            print("Local TCP ports are free and the TUN device can be opened.")
            return
        preview = {"https": config["https"], "ports": ports, "cdn": config["cdn"]}
        if "docker_user" in config:
            preview["docker_user"] = config["docker_user"]
        print(json.dumps(preview, indent=2))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Error: {exc}\n")


def entrypoint() -> None:
    """Run the CLI and handle terminal cancellation."""
    try:
        main()
    except KeyboardInterrupt as exc:
        print(f"Interrupted. {exc}".rstrip(), file=sys.stderr)
        sys.exit(130)
    except EOFError:
        print("Cancelled.", file=sys.stderr)
        sys.exit(1)
