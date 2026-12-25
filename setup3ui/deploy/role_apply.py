"""Prepare, apply and verify role changes through the local panel."""

import json
import re
import secrets
import sqlite3
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from setup3ui import ASSETS
from setup3ui.deploy.managed import compose
from setup3ui.panel.api import PanelAPI, PanelResponseUnavailable
from setup3ui.panel.health import database_subscription_enabled, verify_https
from setup3ui.panel.inbounds import configured_inbound_tags, disabled_configured_inbound_tags, verify_transit_inbounds
from setup3ui.panel.restore import settings
from setup3ui.panel.role_state import RolePlan, plan_role, read_role_state, setting_matches, write_role_state
from setup3ui.panel.roles import (
    MASK, ROLE_STRATEGIES, SYSTEM_RULES, TRANSIT_BLOCK_TAG, XRAY_REVISION_PREFIX, RoleInputs, _json_file, _json_object,
)
from setup3ui.panel.xui_settings import REDACTED_FIELDS

XRAY_READ = "panel/api/xray/"
XRAY_UPDATE = "panel/api/xray/update"
SETTING_READ = "panel/api/setting/all"
SETTING_UPDATE = "panel/api/setting/update"
XRAY_RESTART = "panel/api/server/restartXrayService"
GEOFILE_UPDATE = "panel/api/server/updateGeofile"
DEFAULT_TEST_URL = "https://www.google.com/generate_204"
DOWNLOADABLE_GEOFILES = frozenset({
    "geoip.dat", "geosite.dat", "geoip_RU.dat", "geosite_RU.dat", "geoip_IR.dat", "geosite_IR.dat",
})
_EXT_GEOFILE_RE = re.compile(r"^!?ext:([^:]+):")


@dataclass
class RoleUpdate:
    """A validated plan and the live values it will replace."""

    plan: RolePlan
    current_template: dict[str, Any]
    current_settings: dict[str, Any]
    outbound_test_url: str
    previous: dict[str, Any]

    @property
    def changes_xray(self) -> bool:
        return self.current_template != self.plan.template

    @property
    def changes_settings(self) -> bool:
        return not _settings_match(self.current_settings, self.plan.settings)


def _object(value: object, label: str) -> dict[str, Any]:
    if isinstance(value, str):
        return _json_object(value, label)
    if not isinstance(value, dict):
        raise ValueError(f"3x-ui did not return {label}.")
    return value


def _local_template(rows: Mapping[str, str]) -> tuple[dict[str, Any], bool]:
    raw = rows.get("xrayTemplateConfig")
    if not raw:
        return _json_file(ASSETS / "xray-default.json", "the stock Xray template"), False
    template = _json_object(raw, "the saved Xray template")
    wrapped = False
    for _ in range(8):
        if "xraySetting" not in template or {"inbounds", "outbounds", "api"} & template.keys():
            return template, wrapped
        template = _object(template["xraySetting"], "the saved Xray template")
        wrapped = True
    raise ValueError("The saved Xray template has too many wrappers.")


def _xray_from_api(api: PanelAPI) -> tuple[dict[str, Any], str, list[str]]:
    data = _object(api.call(XRAY_READ, {}, sensitive=True), "Xray settings")
    template = _object(data.get("xraySetting"), "the Xray template")
    url = data.get("outboundTestUrl")
    if not isinstance(url, str) or not url:
        raise ValueError("3x-ui did not return the outbound test URL.")
    tags = data.get("subscriptionOutboundTags", [])
    if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
        raise ValueError("3x-ui returned invalid subscription outbound tags.")
    return template, url, tags


def _cached_runtime_tags(database: Path, *, prepended_only: bool = False) -> list[str]:
    # The API computes these from enabled subscriptions. Offline previews use their local cache.
    try:
        with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
            columns = {row[1] for row in db.execute("PRAGMA table_info(outbound_subscriptions)")}
            required = {"enabled", "last_fetched_outbounds"}
            if prepended_only:
                required.add("prepend")
            if not required <= columns:
                return []
            query = "SELECT last_fetched_outbounds FROM outbound_subscriptions WHERE enabled = 1"
            caches = db.execute(query + (" AND prepend = 1" if prepended_only else "")).fetchall()
    except sqlite3.Error:
        raise ValueError("Could not read cached subscription outbound tags.") from None
    tags = []
    for (cache,) in caches:
        if not cache:
            continue
        try:
            outbounds = json.loads(cache)
        except (ValueError, RecursionError):
            continue
        if isinstance(outbounds, list):
            tags.extend(
                item["tag"] for item in outbounds
                if isinstance(item, dict) and isinstance(item.get("tag"), str) and item["tag"]
            )
    return tags


def _check_runtime_order(database: Path, role: str, tags: Sequence[str]) -> None:
    if role == "exit" and tags and set(tags).intersection(_cached_runtime_tags(database, prepended_only=True)):
        raise ValueError("The exit role requires direct as the first runtime Xray outbound. Disable subscription prepend.")


def _local_transit_tags(database: Path, config: Mapping[str, Any]) -> list[str]:
    tags = configured_inbound_tags(config)
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
        try:
            records = [
                {"tag": tag, "enable": bool(enabled), "sniffing": sniffing, "nodeId": node_id, "protocol": protocol}
                for tag, enabled, sniffing, node_id, protocol in db.execute(
                    "SELECT tag, enable, sniffing, node_id, protocol FROM inbounds"
                )
            ]
        except sqlite3.Error:
            raise ValueError("Could not read the configured transit inbounds.") from None
    return verify_transit_inbounds(records, tags, allow_disabled=disabled_configured_inbound_tags(config))


def _read_all_settings(api: PanelAPI) -> dict[str, Any]:
    return _object(api.call(SETTING_READ, {}, sensitive=True), "panel settings")


def _settings_match(observed: Mapping[str, Any], expected: Mapping[str, Any]) -> bool:
    return all(key in observed and setting_matches(key, observed[key], value) for key, value in expected.items())


def _read_desired_settings(
    api: PanelAPI, rows: Mapping[str, str], desired_keys: set[str],
) -> dict[str, Any]:
    values = _read_all_settings(api)
    missing = desired_keys - values.keys() - REDACTED_FIELDS
    if missing:
        fields = ", ".join(sorted(missing))
        raise ValueError(f"The installed 3x-ui API does not expose these settings: {fields}.")
    # Compare redacted values only when explicitly requested by the operator.
    values.update({key: rows.get(key, "") for key in desired_keys & REDACTED_FIELDS})
    return values


def _persisted_setting(desired: object) -> str:
    if type(desired) is bool:
        return str(desired).lower()
    return str(desired)


def _referenced_geofiles(template: Mapping[str, Any]) -> list[str]:
    """Return known downloadable geo database filenames referenced in the template."""
    found: set[str] = set()

    def scan(value: object) -> None:
        if isinstance(value, str):
            match = _EXT_GEOFILE_RE.match(value)
            if match and match.group(1) in DOWNLOADABLE_GEOFILES:
                found.add(match.group(1))
        elif isinstance(value, Mapping):
            for item in value.values():
                scan(item)
        elif isinstance(value, list):
            for item in value:
                scan(item)

    scan(template)
    return sorted(found)


def check_xray(directory: Path, template: Mapping[str, Any], *, api: PanelAPI | None = None) -> None:
    """Validate the proposed template with the panel's actual Xray and geodata."""
    geofiles = _referenced_geofiles(template)
    checks = " && ".join(f"test -f /app/bin/{name}" for name in geofiles)
    prefix = f"{checks} || exit 68; " if checks else ""
    script = (
        f"{prefix}"
        "set -- /app/bin/xray-linux-*; test \"$#\" = 1 && test -x \"$1\" || exit 69; "
        "export XRAY_LOCATION_ASSET=/app/bin; exec \"$1\" run -test -config stdin:"
    )
    payload = json.dumps(template, ensure_ascii=False)
    for attempt in range(2):
        try:
            compose(
                directory, "exec", "-T", "panel", "/bin/sh", "-ec", script,
                input_text=payload, capture=True, timeout=30,
            )
            return
        except subprocess.CalledProcessError as exc:
            if exc.returncode == 68:
                if attempt == 0 and api is not None and geofiles:
                    for name in geofiles:
                        api.call(f"{GEOFILE_UPDATE}/{name}", {}, write=True, timeout=180.0)
                    continue
                raise ValueError("Missing 3x-ui RU geodata. Run x-ui update-all-geofiles.") from None
            if exc.returncode == 69:
                raise ValueError("Could not find the Xray binary in the running panel.") from None
            raise ValueError("Xray rejected the proposed template. Check its rules, outbounds and geodata categories.") from None
        except subprocess.TimeoutExpired:
            raise ValueError("Timed out while validating the Xray template.") from None


XRAY_RUNTIME_TIMEOUT = 12.0


def _revision_rule(tag: str) -> dict[str, Any]:
    return {"type": "field", "ruleTag": tag, "inboundTag": [tag], "outboundTag": "blocked"}


def _without_xray_revision(template: dict[str, Any]) -> dict[str, Any]:
    routing = template.get("routing")
    if not isinstance(routing, dict) or not isinstance(routing.get("rules"), list):
        return template
    rules = []
    for rule in routing["rules"]:
        tag = rule.get("ruleTag") if isinstance(rule, dict) else None
        if isinstance(tag, str) and tag.startswith(XRAY_REVISION_PREFIX) and rule == _revision_rule(tag):
            continue
        rules.append(rule)
    return template | {"routing": routing | {"rules": rules}}


def revise_xray_template(current: dict[str, Any], desired: dict[str, Any]) -> dict[str, Any]:
    """Give a changed template a rule tag that only a core loading it can report."""
    revised = _without_xray_revision(desired)
    if _without_xray_revision(current) == revised:
        return current
    # No listener uses this unique inbound tag, so this rule never handles client traffic.
    marker = _revision_rule(XRAY_REVISION_PREFIX + secrets.token_hex(16))
    rules = revised["routing"]["rules"]
    # Keep the system rules first and any final client rule last.
    system_count = len(SYSTEM_RULES)
    if len(rules) > 1 and rules[1].get("ruleTag") == TRANSIT_BLOCK_TAG:
        system_count += 1
    position = len(rules)
    if len(rules) > system_count:
        position -= 1
    rules.insert(position, marker)
    return revised


def _runtime_rules(template: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [
        {key: value for key, value in rule.items() if key not in {"comment", "enabled"}}
        for rule in template["routing"]["rules"]
        if rule.get("enabled") is not False or rule.get("outboundTag") == "api"
    ]


def _runtime_matches(
    template: Mapping[str, Any], actual: Mapping[str, Any], reported: Mapping[str, Any], *, role: str,
) -> bool:
    expected_rules = _runtime_rules(template)
    running_rules = _runtime_rules(actual)
    # 3x-ui can prepend its internal egress bridge rules and inject subscription outbounds.
    if expected_rules and running_rules[-len(expected_rules):] != expected_rules:
        return False
    sections = ("dns", "observatory", "burstObservatory")
    if any(actual.get(key) != template.get(key) for key in sections):
        return False
    runtime_routing = {key: value for key, value in actual["routing"].items() if key != "rules"}
    expected_routing = {key: value for key, value in template["routing"].items() if key != "rules"}
    if runtime_routing != expected_routing:
        return False
    live = [(rule.get("ruleTag", ""), rule.get("tag", "")) for rule in reported.get("rules", [])]
    configured = [(rule.get("ruleTag", ""), rule.get("outboundTag", "")) for rule in running_rules]
    # The unique revision tag proves the running core loaded this write, even for DNS-only changes.
    if live != configured:
        return False
    running_outbounds = actual["outbounds"]
    if role == "exit":
        if not running_outbounds or running_outbounds[0].get("tag") != "direct":
            return False
        expected_direct = next((item for item in template.get("outbounds", []) if item.get("tag") == "direct"), {})
        expected_strategy = ((expected_direct.get("streamSettings") or {}).get("sockopt") or {}).get("domainStrategy")
        actual_strategy = ((running_outbounds[0].get("streamSettings") or {}).get("sockopt") or {}).get("domainStrategy")
        if expected_strategy is not None and actual_strategy != expected_strategy:
            return False
        expected_warp = next((item for item in template.get("outbounds", []) if item.get("tag") == "warp"), None)
        if expected_warp is not None:
            actual_warp = next((item for item in running_outbounds if item.get("tag") == "warp"), None)
            if actual_warp != expected_warp:
                return False
    if role == "transit":
        desired_by_tag = {item["tag"]: item for item in template["outbounds"] if item.get("tag")}
        actual_by_tag = {item["tag"]: item for item in running_outbounds if item.get("tag")}
        observatory = template.get("observatory") or {}
        return all(
            actual_by_tag.get(tag) == desired_by_tag[tag]
            for tag in observatory.get("subjectSelector", ()) if tag in desired_by_tag
        )
    return True


def verify_running_xray(
    directory: Path, template: Mapping[str, Any], *, role: str, timeout: float = XRAY_RUNTIME_TIMEOUT,
) -> None:
    """Confirm both the launched config and routing rules reported by the running core."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            raw = compose(
                directory, "exec", "-T", "panel", "cat", "/app/bin/config.json", capture=True, timeout=3,
            ).stdout
            runtime = _json_object(raw, "the running Xray configuration")
            api_port, = (item["port"] for item in runtime["inbounds"] if item.get("tag") == "api")
            if type(api_port) is not int or not 1 <= api_port <= 65535:
                raise ValueError("Invalid local Xray API port.")
            raw_routes = compose(
                directory, "exec", "-T", "panel", "/bin/sh", "-ec",
                'server="$1"; set -- /app/bin/xray-linux-*; exec "$1" api lsrules --server="$server" --timeout=2',
                "sh", f"127.0.0.1:{api_port}", capture=True, timeout=3,
            ).stdout
            if _runtime_matches(template, runtime, _json_object(raw_routes, "Xray routing rules"), role=role):
                return
        except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
            pass
        if time.monotonic() >= deadline:
            raise ValueError("The running Xray configuration does not match the expected role configuration.")
        time.sleep(min(0.5, max(0, deadline - time.monotonic())))


def verify_running_inbounds(directory: Path, expected: set[str], retired: set[str]) -> None:
    """Check that the live Xray API reports the new listener tags."""
    deadline = time.monotonic() + XRAY_RUNTIME_TIMEOUT
    while True:
        try:
            raw = compose(directory, "exec", "-T", "panel", "cat", "/app/bin/config.json", capture=True, timeout=3).stdout
            runtime = _json_object(raw, "the running Xray configuration")
            port, = (item["port"] for item in runtime["inbounds"] if item.get("tag") == "api")
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError("Invalid local Xray API port.")
            report = compose(
                directory, "exec", "-T", "panel", "sh", "-ec",
                'server="$1"; set -- /app/bin/xray-linux-*; exec "$1" api lsi --server="$server" --timeout=2 --isOnlyTags=true',
                "sh", f"127.0.0.1:{port}", capture=True, timeout=3,
            ).stdout
            tags = {item["tag"] for item in _json_object(report, "Xray listeners")["inbounds"]}
            if expected <= tags and not retired & tags:
                return
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
            pass
        if time.monotonic() >= deadline:
            raise ValueError("The running Xray did not confirm the inbound tag change.")
        time.sleep(0.5)


def verify_restored_xray(directory: Path, role: str, *, timeout: float = XRAY_RUNTIME_TIMEOUT) -> None:
    """Verify the restored persisted template against Xray without logging in to the panel."""
    template, _ = _local_template(settings(directory / "db" / "x-ui.db"))
    # A snapshot may intentionally contain the pre-role outbound order.
    verify_running_xray(directory, template, role="transit" if role == "transit" else "none", timeout=timeout)


def prepare_role(
    directory: Path,
    config: Mapping[str, Any],
    inputs: RoleInputs,
    api: PanelAPI,
    *,
    fresh: bool = False,
    force: bool = False,
    client_tags: Sequence[str] = (),
    allow_deactivate_transit: bool = False,
) -> RoleUpdate:
    """Read the live state and compile the proposed template before any write."""
    database = directory / "db" / "x-ui.db"
    rows = settings(database)
    template, wrapped = _local_template(rows)
    url = rows.get("xrayOutboundTestUrl") or DEFAULT_TEST_URL
    runtime_outbound_tags = []
    if config["role"] in ROLE_STRATEGIES:
        if wrapped:
            runtime_outbound_tags = _cached_runtime_tags(database)
        else:
            template, url, runtime_outbound_tags = _xray_from_api(api)
        _check_runtime_order(database, config["role"], runtime_outbound_tags)
    all_settings = _read_desired_settings(api, rows, set(inputs.xui_settings))
    previous = {} if fresh else read_role_state(directory, config["role"])
    effective_inputs = inputs
    if config["role"] == "exit" and config.get("warp") and inputs.warp_outbound is None:
        from setup3ui.panel.warp import provision_warp_outbound

        effective_inputs = replace(
            inputs,
            warp_outbound=provision_warp_outbound(api, config, directory, existing_template=template),
        )
    plan = plan_role(
        config, effective_inputs, _without_xray_revision(template) if config["role"] in ROLE_STRATEGIES else template,
        all_settings, previous, fresh=fresh, force=force, client_tags=client_tags,
        runtime_outbound_tags=runtime_outbound_tags,
        allow_deactivate_transit=allow_deactivate_transit,
    )
    if config["role"] in ROLE_STRATEGIES:
        plan = replace(plan, template=revise_xray_template(template, plan.template))
    prepared = RoleUpdate(plan, template, all_settings, url, previous)
    if prepared.changes_xray:
        check_xray(directory, plan.template, api=api)
    return prepared


def _write_confirmed(
    write: Callable[[], object], confirmed: Callable[[], bool], label: str,
    *, before_write: Callable[[], None] | None = None,
) -> None:
    if before_write is not None:
        before_write()
    try:
        write()
    except (PanelResponseUnavailable, TimeoutError, ConnectionError):
        if not confirmed():
            raise ValueError(f"The panel did not confirm the {label} write.") from None
    else:
        if not confirmed():
            raise ValueError(f"3x-ui did not retain the requested {label}.")


def write_xray(
    api: PanelAPI, current: Mapping[str, Any], desired: Mapping[str, Any], outbound_test_url: str,
    *, before_write: Callable[[], None] | None = None,
) -> None:
    """Persist an Xray template and confirm the result through the local API."""
    if current == desired:
        return
    form = {
        "xraySetting": json.dumps(desired, ensure_ascii=False),
        "outboundTestUrl": outbound_test_url,
    }
    _write_confirmed(
        lambda: api.call(XRAY_UPDATE, form, form=True, sensitive=True, write=True),
        lambda: _xray_from_api(api)[:2] == (desired, outbound_test_url),
        "Xray template",
        before_write=before_write,
    )
    try:
        api.call(XRAY_RESTART, {}, sensitive=True, write=True)
    except (PanelResponseUnavailable, TimeoutError, ConnectionError):
        # The final live verification establishes whether an ambiguous restart took effect.
        pass


def write_role(
    directory: Path, api: PanelAPI, update: RoleUpdate,
    *, before_write: Callable[[], None] | None = None,
) -> None:
    """Write and confirm changed objects, restarting services that read them on startup."""
    write_xray(api, update.current_template, update.plan.template, update.outbound_test_url, before_write=before_write)
    if update.changes_settings:
        # Leave redacted credentials out unless explicitly set. 3x-ui preserves them on update.
        form = {
            key: value for key, value in update.current_settings.items()
            if key not in REDACTED_FIELDS and not (key.startswith("has") and key[3:4].isupper())
        } | update.plan.settings
        secret_keys = REDACTED_FIELDS & update.plan.settings.keys()

        def confirmed() -> bool:
            rows = settings(directory / "db" / "x-ui.db") if secret_keys else {}
            observed = _read_desired_settings(api, rows, set(update.plan.settings))
            return _settings_match(observed, update.plan.settings)

        _write_confirmed(
            lambda: api.call(SETTING_UPDATE, form, sensitive=True, write=True),
            confirmed,
            "panel settings",
            before_write=before_write,
        )
        compose(directory, "restart", "panel")


def finish_role(directory: Path, config: Mapping[str, Any], update: RoleUpdate) -> None:
    """Verify persisted settings and record ownership after service health checks."""
    if update.changes_settings or config["role"] == "panel":
        rows = settings(directory / "db" / "x-ui.db")
    else:
        rows = {}
    if update.changes_settings:
        expected = {key: _persisted_setting(value) for key, value in update.plan.settings.items()}
        mismatches = {
            key for key, value in expected.items() if key not in rows or not setting_matches(key, rows[key], value)
        }
        if mismatches:
            fields = ", ".join(sorted(mismatches))
            raise ValueError(f"3x-ui settings differ after restarting the panel: {fields}.")
    if config["role"] == "panel" and database_subscription_enabled(rows) and rows.get("subJsonEnable") == "true":
        path = rows.get("subJsonPath") or "/json/"
        if not re.fullmatch(r"/[A-Za-z0-9_~/.-]*/", path) or {".", ".."} & set(path.split("/")):
            raise ValueError("The panel has an invalid JSON subscription path.")
        port = 443 if config["https"] == "caddy" else config["subscription_port"]
        verify_https(
            config["subscription_domain"], port, path + "setup-check-" + secrets.token_hex(12),
            {404}, header=("Cache-Control", "no-store"),
        )
    if config["role"] != "none":
        verify_running_xray(directory, update.plan.template, role=config["role"])
    if update.plan.state != update.previous:
        write_role_state(directory, update.plan.state)


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            normalized = key.lower()
            if normalized in {"id", "email", "headers", "webhook", "users", "clients", "pass", "reserved"} or any(
                word in normalized for word in ("password", "token", "privatekey", "secret")
            ):
                result[key] = MASK
            else:
                result[key] = _redact(item)
        return result
    if isinstance(value, list):
        return [_redact(item) for item in value]
    return value


def render_live_role(
    directory: Path, config: Mapping[str, Any], inputs: RoleInputs, *, force: bool = False,
) -> dict[str, Any]:
    """Read the installed configuration without invoking the panel's reparative Xray endpoint."""
    database = directory / "db" / "x-ui.db"
    rows = settings(database)
    template, _ = _local_template(rows)
    previous = read_role_state(directory, config["role"])
    tags = _cached_runtime_tags(database) if config["role"] in ROLE_STRATEGIES else []
    _check_runtime_order(database, config["role"], tags)
    client_tags = _local_transit_tags(database, config) if config["role"] == "transit" else []
    effective_inputs = inputs
    if config["role"] == "exit" and config.get("warp") and inputs.warp_outbound is None:
        from setup3ui.panel.warp import placeholder_warp_outbound

        existing_warp = next(
            (item for item in template.get("outbounds", []) if isinstance(item, dict) and item.get("tag") == "warp"),
            None,
        )
        effective_inputs = replace(
            inputs,
            warp_outbound=existing_warp if existing_warp is not None else placeholder_warp_outbound(config["warp_endpoint"]),
        )
    plan = plan_role(
        config, effective_inputs, _without_xray_revision(template) if config["role"] in ROLE_STRATEGIES else template,
        rows, previous, force=force,
        runtime_outbound_tags=tags, client_tags=client_tags,
    )
    preview = _redact(plan.template)
    for outbound in preview.get("outbounds", []):
        if outbound.get("tag") not in {"direct", "blocked"}:
            for key in outbound.keys() - {"tag", "protocol"}:
                outbound[key] = MASK
    return preview
