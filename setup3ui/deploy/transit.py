"""Stage transit with traffic blocked and activate only after a fresh probe."""

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import Any

from setup3ui.deploy.role_apply import (
    RoleUpdate, check_xray, prepare_role, revise_xray_template, verify_running_xray, write_role, write_xray,
)
from setup3ui.panel.api import PanelAPI, PanelResponseUnavailable
from setup3ui.panel.inbounds import configured_inbound_tags, disabled_configured_inbound_tags, verify_transit_inbounds
from setup3ui.panel.role_state import TRANSIT_PHASE, blocked_transit_plan, refresh_blocked_transit_state
from setup3ui.panel.roles import RoleInputs, with_transit_block

INBOUNDS = "panel/api/inbounds/list"
ROUTE_TEST = "panel/api/xray/routeTest"
OBSERVATORY = "panel/api/server/xrayObservatory"
PROBE_TIMEOUT = 45.0
POLL_INTERVAL = 1.0
ROUTER_TIMEOUT = 10.0


@dataclass
class TransitUpdate:
    """The validated blocked and final configurations and their intended participants."""

    update: RoleUpdate
    guarded: dict[str, Any]
    staged: RoleUpdate
    tags: list[str]
    exits: frozenset[str]
    transition: bool
    warp_exits: frozenset[str] = frozenset()
    allow_disabled: frozenset[str] = frozenset()


class TransitActivationTimeout(ValueError):
    """No current exit passed its probe while the client block was active."""

    def __init__(self, pending: RoleUpdate, *, refreshed_guard: bool = False) -> None:
        super().__init__("No configured transit exit passed a fresh health check before the timeout.")
        self.pending = pending
        self.refreshed_guard = refreshed_guard


def prepare_transit(
    directory: Path,
    config: Mapping[str, Any],
    inputs: RoleInputs,
    api: PanelAPI,
    *,
    fresh: bool = False,
    force: bool = False,
    expected_tags: Sequence[str] | None = None,
    adding_clients: bool = False,
    extra_allow_disabled: Sequence[str] | set[str] | frozenset[str] = (),
    exclude_tags: Sequence[str] | set[str] | frozenset[str] = (),
    allow_deactivate_transit: bool = False,
) -> TransitUpdate:
    """Validate both transit phases before the initial panel write."""
    tags = list(expected_tags) if expected_tags is not None else configured_inbound_tags(config, verify_sniffing=fresh)
    allow_disabled = frozenset(disabled_configured_inbound_tags(config))
    tags = verify_transit_inbounds(
        api.call(INBOUNDS, sensitive=True), tags,
        require_expected=not (fresh or adding_clients),
        allow_disabled=allow_disabled | frozenset(extra_allow_disabled),
        exclude_tags=exclude_tags,
    )
    if not (inputs.outbounds or inputs.warp_outbounds) and not config["transit"]["allow_pending_exits"]:
        raise ValueError("Transit requires outbound files or transit.allow_pending_exits: true.")
    update = prepare_role(
        directory, config, inputs, api, fresh=fresh, force=force, client_tags=tags,
        allow_deactivate_transit=allow_deactivate_transit,
    )
    exits = frozenset(outbound["tag"] for outbound in inputs.outbounds)
    warp_exits = frozenset(outbound["tag"] for outbound in inputs.warp_outbounds)
    any_exits = bool(exits or warp_exits)
    transition = fresh or update.changes_xray or bool(any_exits and update.previous.get(TRANSIT_PHASE) == "blocked")
    if not any_exits:
        return TransitUpdate(update, update.plan.template, update, tags, exits, transition, warp_exits, allow_disabled)
    guarded = revise_xray_template(update.current_template, with_transit_block(update.current_template, tags))
    blocked = blocked_transit_plan(update.plan, tags)
    staged = replace(update, plan=replace(blocked, template=revise_xray_template(guarded, blocked.template)))
    if transition:
        if guarded != update.current_template:
            check_xray(directory, guarded, api=api)
        if staged.plan.template != guarded:
            check_xray(directory, staged.plan.template, api=api)
    return TransitUpdate(update, guarded, staged, tags, exits, transition, warp_exits, allow_disabled)


def _verify_client_scope(api: PanelAPI, tags: Sequence[str], allow_disabled: frozenset[str] = frozenset()) -> None:
    actual = verify_transit_inbounds(api.call(INBOUNDS, sensitive=True), tags, allow_disabled=allow_disabled)
    if list(tags) != actual:
        new = ", ".join(sorted(set(actual) - set(tags)))
        raise ValueError(f"Transit client inbounds changed during application: {new}. Reapply the configuration.")


def verify_blocked(api: PanelAPI, tags: Sequence[str]) -> None:
    """Confirm the running core routes each client tag to blackhole."""
    deadline = time.monotonic() + ROUTER_TIMEOUT
    for tag in tags:
        while True:
            try:
                response = api.call(
                    ROUTE_TEST, {"ip": "1.1.1.1", "inboundTag": tag, "port": 443, "network": "tcp"},
                    form=True, sensitive=True,
                )
                break
            except (OSError, ValueError):
                if time.monotonic() >= deadline:
                    raise ValueError("The running Xray could not verify the transit client block.") from None
                # After a process restart the panel can answer before Xray's router is listening.
                time.sleep(min(POLL_INTERVAL, max(0, deadline - time.monotonic())))
        if not isinstance(response, dict) or response.get("outboundTag") != "blocked":
            raise ValueError("The running Xray did not confirm the transit client block.")


def _fresh_observation(report: object, exits: frozenset[str], since: int) -> bool:
    if not isinstance(report, list):
        return False
    for entry in report:
        if not isinstance(entry, dict) or not isinstance(entry.get("tag"), str) or entry["tag"] not in exits:
            continue
        if entry.get("alive") is not True:
            continue
        tried, seen = entry.get("lastTryTime"), entry.get("lastSeenTime")
        observed = entry.get("updatedAt")
        if all(type(value) is int for value in (tried, seen, observed)) and observed >= seen >= tried > since:
            return True
    return False


def _wait_for_exit(api: PanelAPI, exits: frozenset[str], since: int, *, warp_exits: frozenset[str] = frozenset()) -> bool:
    groups = [group for group in (exits, warp_exits) if group]
    deadline = time.monotonic() + PROBE_TIMEOUT
    while time.monotonic() < deadline:
        try:
            report = api.call(OBSERVATORY, sensitive=True)
        except PanelResponseUnavailable:
            report = None
        fresh = bool(groups) and all(_fresh_observation(report, group, since) for group in groups)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if fresh:
            return True
        time.sleep(min(POLL_INTERVAL, remaining))
    return False


def apply_transit(
    directory: Path,
    api: PanelAPI,
    prepared: TransitUpdate,
    *,
    enable_clients: Callable[[], None] | None = None,
    before_write: Callable[[], None] | None = None,
) -> RoleUpdate:
    """Activate the prepared configuration or leave its verified client block in place."""
    update = prepared.update
    if not prepared.transition:
        if enable_clients is not None:
            enable_clients()
            _verify_client_scope(api, prepared.tags, prepared.allow_disabled)
        if not (prepared.exits or prepared.warp_exits):
            verify_blocked(api, prepared.tags)
        write_role(directory, api, update, before_write=before_write)
        return update

    write_template = partial(write_xray, api, outbound_test_url=update.outbound_test_url, before_write=before_write)
    write_template(update.current_template, prepared.guarded)
    verify_blocked(api, prepared.tags)
    if enable_clients is not None:
        enable_clients()
        _verify_client_scope(api, prepared.tags, prepared.allow_disabled)
        verify_blocked(api, prepared.tags)

    if enable_clients is None:
        _verify_client_scope(api, prepared.tags, prepared.allow_disabled)

    if prepared.exits or prepared.warp_exits:
        stage = prepared.staged
        write_template(prepared.guarded, stage.plan.template)
        verify_blocked(api, prepared.tags)
        verify_running_xray(directory, stage.plan.template, role="transit")
        after_apply = int(time.time())
        ready = (
            _wait_for_exit(api, prepared.exits, after_apply, warp_exits=prepared.warp_exits)
            if prepared.warp_exits
            else _wait_for_exit(api, prepared.exits, after_apply)
        )
        if not ready:
            if update.previous.get(TRANSIT_PHASE) == "blocked" and prepared.guarded != update.current_template:
                # Restoring an older pending scope could leave new GUI inbounds uncovered.
                write_template(stage.plan.template, prepared.guarded)
                _verify_client_scope(api, prepared.tags, prepared.allow_disabled)
                verify_blocked(api, prepared.tags)
                refreshed = replace(update, plan=replace(
                    update.plan, template=prepared.guarded, settings={},
                    state=refresh_blocked_transit_state(update.previous, prepared.tags),
                ))
                raise TransitActivationTimeout(refreshed, refreshed_guard=True)
            if enable_clients is not None and stage.changes_settings:
                write_role(directory, api, replace(stage, current_template=stage.plan.template), before_write=before_write)
                verify_blocked(api, prepared.tags)
            raise TransitActivationTimeout(stage)
        _verify_client_scope(api, prepared.tags, prepared.allow_disabled)
        write_template(stage.plan.template, update.plan.template)

    # Xray is already in the final state. A settings update may reload the panel.
    write_role(directory, api, replace(update, current_template=update.plan.template), before_write=before_write)
    return update
