"""Plan a role change from its desired inputs, current values and last applied state."""

import json
import re
from collections.abc import Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlunsplit

from setup3ui.config import has_warp_inbound
from setup3ui.deploy.managed import ROLE_STATE_FILE
from setup3ui.host.files import atomic_write
from setup3ui.panel.inbounds import default_warp_tag
from setup3ui.panel.roles import (
    EXIT_WARP_ROUTE_TAG,
    ROLE_STRATEGIES,
    SYSTEM_RULES,
    TRANSIT_PINNED_BLOCK_PREFIX,
    TRANSIT_PINNED_ROUTE_PREFIX,
    TRANSIT_PINNED_RU_BLOCKED_PREFIX,
    TRANSIT_WARP_BLOCK_TAG,
    TRANSIT_WARP_ROUTE_TAG,
    TRANSIT_WARP_RU_BLOCKED_TAG,
    RoleInputs,
    _route_target,
    _rule_conditions,
    build_xray_template,
    pinned_client_groups,
    rule_digest,
    transit_block_rule,
    transit_pinned_block_rule,
    transit_pinned_route_rule,
    transit_route_rule,
    transit_warp_block_rule,
    transit_warp_route_rule,
    with_transit_block,
)

STATE_VERSION = 1
RULE_PREFIX = "routing/rules/"
RULE_ORDER = "routing/ruleOrder"
DOMAIN_STRATEGY = "routing/domainStrategy"
DIRECT_DOMAIN_STRATEGY = "outbounds/direct/streamSettings/sockopt/domainStrategy"
STATE_KEYS = ("files", "objects")
ORDER_KEYS = ("manualOrder", "borrowedRules")
DIGEST = re.compile(r"[0-9a-f]{64}")
TRANSIT_PHASE = "transitPhase"
PROXY_KEY = "routing/balancers/proxy"
PROXY_WARP_KEY = "routing/balancers/proxy-warp"


@dataclass
class RolePlan:
    """Desired values and the ownership information to persist after verification."""

    template: dict[str, Any]
    settings: dict[str, Any]
    state: dict[str, Any]


def read_role_state(directory: Path, role: str) -> dict[str, Any]:
    """Read the last applied checksums if the installation has a role record."""
    path = directory / ROLE_STATE_FILE
    try:
        state = json.loads(path.read_bytes())
    except FileNotFoundError:
        return {}
    except (ValueError, RecursionError):
        raise ValueError("The saved role state is invalid.") from None
    if (
        not isinstance(state, dict)
        or type(state.get("version")) is not int
        or state["version"] != STATE_VERSION
        or state.get("role") != role
        or (TRANSIT_PHASE in state and state[TRANSIT_PHASE] not in ("blocked", "active"))
        or any(
            not isinstance(state.get(key), dict)
            or not all(isinstance(value, str) and DIGEST.fullmatch(value) for value in state[key].values())
            for key in STATE_KEYS
        )
        or any(
            not isinstance(state[key], list)
            or not all(isinstance(value, str) and DIGEST.fullmatch(value) for value in state[key])
            for key in ORDER_KEYS if key in state
        )
    ):
        raise ValueError("The saved role state is invalid or belongs to a different role.")
    return state


def write_role_state(directory: Path, state: Mapping[str, Any]) -> None:
    """Commit role ownership and checksums atomically."""
    atomic_write(directory / ROLE_STATE_FILE, (json.dumps(state, indent=2, sort_keys=True) + "\n").encode(), 0o600)


def _pointer(*parts: str) -> str:
    return "/".join(part.replace("~", "~0").replace("/", "~1") for part in parts)


def _dns_objects(dns: Mapping[str, Any], parent: tuple[str, ...] = ("dns",)) -> dict[str, Any]:
    objects = {}
    for key, value in dns.items():
        path = (*parent, key)
        if isinstance(value, dict):
            objects.update(_dns_objects(value, path))
        else:
            objects[_pointer(*path)] = value
    return objects


def _remove_dns_object(template: dict[str, Any], key: str) -> None:
    path = [part.replace("~1", "/").replace("~0", "~") for part in key.split("/")]
    parents = [template]
    for part in path[:-1]:
        child = parents[-1].get(part)
        if not isinstance(child, dict):
            return
        parents.append(child)
    parents[-1].pop(path[-1], None)
    for parent, part in reversed(list(zip(parents[:-1], path[:-1], strict=True))):
        if parent.get(part) == {}:
            parent.pop(part)


def _normalized_setting(key: str, value: Any) -> Any:
    if key in {"subJsonRoutingRules", "subJsonDns"} and isinstance(value, str) and value:
        try:
            return json.loads(value)
        except (ValueError, RecursionError):
            pass
    return value


def setting_matches(key: str, current: Any, desired: Any) -> bool:
    """Compare panel values, including JSON strings whose formatting may differ."""
    return _normalized_setting(key, current) == _normalized_setting(key, desired)


def _rule_key(rule: Mapping[str, Any]) -> str:
    tag = rule.get("ruleTag")
    return RULE_PREFIX + rule_digest({"tag": tag}) if tag else ""


def _rule_signature(rule: Mapping[str, Any]) -> str:
    return rule_digest({
        "conditions": _rule_conditions(rule), "target": _route_target(rule),
        "enabled": rule.get("enabled") is not False,
    })


def _restore_borrowed_positions(
    rules: list[dict[str, Any]], previous: Mapping[str, Any],
) -> list[dict[str, Any]]:
    borrowed = set(previous.get("borrowedRules", ()))
    if not borrowed:
        return rules
    order = previous.get("manualOrder", ())
    positions = {digest: index for index, digest in enumerate(order)}
    moved = {}
    retained = []
    for rule in rules:
        digest = rule_digest(rule)
        if digest in borrowed and digest in positions:
            moved[digest] = rule
        else:
            retained.append(rule)
    for digest in order:
        if digest not in moved:
            continue
        rank = positions[digest]
        anchors = [(index, positions[stamp]) for index, rule in enumerate(retained)
                   if (stamp := rule_digest(rule)) in positions]
        earlier = [(index, position) for index, position in anchors if position < rank]
        later = [(index, position) for index, position in anchors if position > rank]
        if earlier:
            insert_at = max(earlier, key=lambda anchor: anchor[1])[0] + 1
        elif later:
            insert_at = min(later, key=lambda anchor: anchor[1])[0]
        else:
            insert_at = len(retained)
        retained.insert(insert_at, moved[digest])
    return retained


def _tag_role_rules(
    rules: Sequence[dict[str, Any]],
    existing: Sequence[dict[str, Any]],
    owned: Mapping[str, str],
) -> tuple[list[dict[str, Any]], set[str], set[str]]:
    system = [_rule_conditions(rule) for rule in SYSTEM_RULES]
    manual = {}
    for rule in existing:
        if isinstance(rule, dict) and _rule_key(rule) not in owned and _rule_conditions(rule) not in system:
            manual.setdefault(_rule_signature(rule), rule)
    result = []
    keys = set()
    borrowed = set()
    for rule in rules:
        duplicate = manual.get(_rule_signature(rule))
        conditions = _rule_conditions(rule)
        if duplicate is not None:
            # An exact manual match supplies the rule in the role's order without transferring ownership.
            result.append(duplicate)
            borrowed.add(rule_digest(duplicate))
        elif conditions in system:
            result.append(rule)
        else:
            tag = "easy-3x-ui-" + rule_digest(conditions)[:24]
            if rule.get("enabled") is False:
                tag += "-disabled"
            tagged = rule if rule.get("ruleTag") else rule | {"ruleTag": tag}
            result.append(tagged)
            keys.add(_rule_key(tagged))
    return result, keys, borrowed


def _rules_by_key(template: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        key: rule for rule in template.get("routing", {}).get("rules", [])
        if isinstance(rule, dict) and (key := _rule_key(rule))
    }


def _fingerprints(objects: Mapping[str, Any]) -> dict[str, str]:
    return {key: rule_digest({"value": value}) for key, value in objects.items()}


def _direct_domain_strategy(template: Mapping[str, Any]) -> Any:
    for outbound in template.get("outbounds", []):
        if isinstance(outbound, dict) and outbound.get("tag") == "direct":
            stream = outbound.get("streamSettings")
            if isinstance(stream, dict) and isinstance(stream.get("sockopt"), dict):
                return stream["sockopt"].get("domainStrategy")
            return None
    return None


def _transit_identity(prefix: str, tag: str) -> str:
    return prefix + rule_digest({"tag": tag})


WARP_OUTBOUND_KEY = _transit_identity("outbounds/", "warp")
EXIT_WARP_ROUTE_KEY = RULE_PREFIX + rule_digest({"tag": EXIT_WARP_ROUTE_TAG})


def _observed_transit_objects(template: Mapping[str, Any]) -> dict[str, Any]:
    objects = {
        _transit_identity("outbounds/", item["tag"]): item
        for item in template.get("outbounds", []) if item.get("tag")
    }
    for balancer in template.get("routing", {}).get("balancers", []):
        if balancer.get("tag") == "proxy":
            objects[PROXY_KEY] = balancer
        elif balancer.get("tag") == "proxy-warp":
            objects[PROXY_WARP_KEY] = balancer
    for selector in (template.get("observatory") or {}).get("subjectSelector", []):
        objects[_transit_identity("observatory/subjects/", selector)] = selector
    return objects


def _remove_owned_transit_objects(template: dict[str, Any], owned: Mapping[str, str]) -> None:
    template["outbounds"] = [
        item for item in template.get("outbounds", [])
        if _transit_identity("outbounds/", item.get("tag", "")) not in owned
    ]
    routing = template["routing"]
    removed_balancers = {tag for key, tag in ((PROXY_KEY, "proxy"), (PROXY_WARP_KEY, "proxy-warp")) if key in owned}
    if removed_balancers:
        routing["balancers"] = [
            item for item in routing.get("balancers", []) if item.get("tag") not in removed_balancers
        ]
    observatory = template.get("observatory")
    if observatory is not None:
        observatory["subjectSelector"] = [
            tag for tag in observatory.get("subjectSelector", [])
            if _transit_identity("observatory/subjects/", tag) not in owned
        ]


def retag_role_state(
    previous: Mapping[str, Any], before: Mapping[str, Any], after: Mapping[str, Any],
) -> dict[str, Any]:
    """Carry ownership across a verified template rename."""
    if not previous:
        return {}
    objects = dict(previous["objects"])
    observed = _rules_by_key(before) | _observed_transit_objects(before)
    updated = _rules_by_key(after) | _observed_transit_objects(after)
    for key in objects.keys() & observed.keys() & updated.keys():
        if objects[key] == _fingerprints({key: observed[key]})[key]:
            objects[key] = _fingerprints({key: updated[key]})[key]
    old_rules = before.get("routing", {}).get("rules", [])
    new_rules = after.get("routing", {}).get("rules", [])
    stamps = {rule_digest(old): rule_digest(new) for old, new in zip(old_rules, new_rules, strict=True)}
    return dict(previous) | {"objects": objects} | {
        key: [stamps.get(stamp, stamp) for stamp in previous[key]] for key in ORDER_KEYS if key in previous
    }


def blocked_transit_plan(plan: RolePlan, tags: Sequence[str]) -> RolePlan:
    """Keep a ready plan's components while blocking client traffic for activation."""
    template = with_transit_block(plan.template, tags)
    block = transit_block_rule(tags)
    objects = dict(plan.state["objects"])
    objects.update(_fingerprints({_rule_key(block): block}))
    order = [key for key in _rules_by_key(template) if key in objects]
    objects.update(_fingerprints({RULE_ORDER: order}))
    return RolePlan(template, plan.settings, plan.state | {"objects": objects, TRANSIT_PHASE: "blocked"})


def refresh_blocked_transit_state(previous: Mapping[str, Any], tags: Sequence[str]) -> dict[str, Any]:
    """Retain the previous plan with the client scope of its temporary block refreshed."""
    block = transit_block_rule(tags)
    return dict(previous) | {"objects": previous["objects"] | _fingerprints({_rule_key(block): block})}


def _check_drift(
    actual: Mapping[str, Any], desired: Mapping[str, Any], previous: Mapping[str, str],
) -> None:
    before = _fingerprints(actual)
    after = _fingerprints(desired)
    conflicts = []
    for key in previous.keys() | desired.keys():
        if before.get(key) == after.get(key):
            continue
        if key in previous:
            if before.get(key) != previous[key]:
                conflicts.append(key)
        elif key in actual and key != RULE_ORDER:
            conflicts.append(key)
    if conflicts:
        diff = "\n".join(f"- {key}: [redacted]\n+ {key}: [redacted]" for key in sorted(conflicts))
        raise ValueError(f"Role settings conflict with panel changes. Use --force-role-conflicts to replace them.\n{diff}")


def plan_role(
    config: Mapping[str, Any],
    inputs: RoleInputs,
    template: Mapping[str, Any],
    settings: Mapping[str, Any],
    previous: Mapping[str, Any],
    *,
    fresh: bool = False,
    force: bool = False,
    client_tags: Sequence[str] = (),
    runtime_outbound_tags: Sequence[str] = (),
    allow_deactivate_transit: bool = False,
) -> RolePlan:
    """Build desired settings and identify edited or removed objects before writing."""
    role = config["role"]
    changes = dict(inputs.xui_settings)
    owned = previous.get("objects", {})
    if role == "panel" and (not settings.get("subJsonURI") or "setting/subJsonURI" in owned):
        domain = config["subscription_domain"]
        authority = domain if config["https"] == "caddy" else f"{domain}:{config['subscription_port']}"
        path = settings.get("subJsonPath") or "/json/"
        if not isinstance(path, str) or not path.startswith("/") or not path.endswith("/"):
            raise ValueError("3x-ui returned an invalid JSON subscription path.")
        changes["subJsonURI"] = urlunsplit(("https", authority, path, "", ""))
    # YAML owns its explicit values. Drift detection covers the generated URI and Xray objects.
    uri_key = "setting/subJsonURI"
    after = {uri_key: changes["subJsonURI"]} if "subJsonURI" in changes else {}
    before = {uri_key: settings["subJsonURI"]} if "subJsonURI" in changes and "subJsonURI" in settings else {}
    owned = {key: digest for key, digest in owned.items() if not key.startswith("setting/") or key == uri_key}
    desired_template = deepcopy(dict(template))
    order_state = {}

    if role in ROLE_STRATEGIES:
        actual_rules = _rules_by_key(template)
        routing = desired_template.get("routing", {})
        existing = _restore_borrowed_positions(routing.get("rules", []), previous)
        routing["rules"] = existing
        tagged, keys, borrowed = _tag_role_rules(inputs.rules, existing, owned)
        if borrowed:
            order_state = {
                "borrowedRules": sorted(borrowed),
                "manualOrder": list(dict.fromkeys(
                    rule_digest(rule) for rule in existing if _rule_key(rule) not in owned
                )),
            }
        previously_managed = {
            rule_digest(rule) for key, rule in actual_rules.items() if key in owned or key in keys
        }
        before.update({key: actual_rules[key] for key in keys | owned.keys() if key in actual_rules})
        before[RULE_ORDER] = [key for key in actual_rules if key in keys or key in owned]
        before[DOMAIN_STRATEGY] = template.get("routing", {}).get("domainStrategy")
        dns_before = _dns_objects(template.get("dns") or {})
        dns_after = _dns_objects(inputs.dns)
        transit_keys = set()
        if role == "transit":
            warp_tag = (config.get("warp_tag") or default_warp_tag(config)) if has_warp_inbound(config) else None
            pinned_groups = pinned_client_groups(config, inputs.outbounds, client_tags)
            pinned_tag_set = {tag for _, group in pinned_groups for tag in group}
            regular_tags = [tag for tag in client_tags if tag != warp_tag and tag not in pinned_tag_set]
            block = transit_block_rule(regular_tags) if regular_tags else None
            active = transit_route_rule(regular_tags) if regular_tags else None
            generated = {
                key for key in (
                    _rule_key(block) if block else "",
                    _rule_key(active) if active else "",
                    _rule_key(transit_warp_block_rule(warp_tag)) if warp_tag else "",
                    _rule_key(transit_warp_route_rule(warp_tag)) if warp_tag else "",
                )
                if key
            }
            pinned_prefixes = (
                TRANSIT_WARP_RU_BLOCKED_TAG,
                TRANSIT_PINNED_BLOCK_PREFIX,
                TRANSIT_PINNED_ROUTE_PREFIX,
                TRANSIT_PINNED_RU_BLOCKED_PREFIX,
            )
            for key, rule in actual_rules.items():
                rule_tag = rule.get("ruleTag", "")
                if isinstance(rule_tag, str) and rule_tag.startswith(pinned_prefixes):
                    generated.add(key)
            for key in actual_rules.keys() & generated:
                previously_managed.add(rule_digest(actual_rules[key]))
                before[key] = actual_rules[key]
            before[RULE_ORDER] = [key for key in actual_rules if key in keys or key in owned or key in generated]
            if (
                not (inputs.outbounds or inputs.warp_outbounds)
                and not (allow_deactivate_transit and config["transit"]["allow_pending_exits"])
                and (
                    previous.get(TRANSIT_PHASE) == "active"
                    or (active and _rule_key(active) in actual_rules and _rule_key(block) not in actual_rules)
                )
            ):
                raise ValueError("An active transit requires at least one outbound file.")
            if not (inputs.outbounds or inputs.warp_outbounds):
                dns_after = {}
            else:
                if inputs.outbounds:
                    transit_keys.add(PROXY_KEY)
                if inputs.warp_outbounds:
                    transit_keys.add(PROXY_WARP_KEY)
                for outbound in [*inputs.outbounds, *inputs.warp_outbounds]:
                    transit_keys.update({
                        _transit_identity("outbounds/", outbound["tag"]),
                        _transit_identity("observatory/subjects/", outbound["tag"]),
                    })
            before.update({
                key: value for key, value in _observed_transit_objects(template).items()
                if key in owned or key in transit_keys
            })
            _remove_owned_transit_objects(desired_template, owned)
        else:
            current_direct_strategy = _direct_domain_strategy(template)
            if current_direct_strategy is not None or DIRECT_DOMAIN_STRATEGY in owned:
                before[DIRECT_DOMAIN_STRATEGY] = current_direct_strategy
            observed_exit = _observed_transit_objects(template)
            if WARP_OUTBOUND_KEY in observed_exit or WARP_OUTBOUND_KEY in owned:
                if WARP_OUTBOUND_KEY in observed_exit:
                    before[WARP_OUTBOUND_KEY] = observed_exit[WARP_OUTBOUND_KEY]
                if inputs.warp_outbound is None and WARP_OUTBOUND_KEY in owned:
                    desired_template["outbounds"] = [
                        item for item in desired_template.get("outbounds", [])
                        if _transit_identity("outbounds/", item.get("tag", "")) != WARP_OUTBOUND_KEY
                    ]
            if EXIT_WARP_ROUTE_KEY in actual_rules:
                previously_managed.add(rule_digest(actual_rules[EXIT_WARP_ROUTE_KEY]))
                before[EXIT_WARP_ROUTE_KEY] = actual_rules[EXIT_WARP_ROUTE_KEY]
            if inputs.warp_outbound is not None and isinstance(config.get("warp_exit_client"), Mapping):
                keys.add(EXIT_WARP_ROUTE_KEY)
                before[RULE_ORDER] = [key for key in actual_rules if key in keys or key in owned]
        before.update({key: value for key, value in dns_before.items() if key in dns_after or key in owned})
        for key in owned.keys() - dns_after.keys():
            if key.startswith("dns/"):
                _remove_dns_object(desired_template, key)
        prepared = RoleInputs(
            rules=tagged, dns=inputs.dns, outbounds=inputs.outbounds,
            warp_outbounds=inputs.warp_outbounds, warp_outbound=inputs.warp_outbound,
        )
        desired_template = build_xray_template(
            desired_template, config, prepared, client_tags,
            previously_managed=previously_managed, force_conflicts=force,
            runtime_outbound_tags=runtime_outbound_tags,
        )
        if role == "transit":
            if regular_tags:
                reg_rule = active if inputs.outbounds else block
                assert reg_rule is not None
                reg_cond = _rule_conditions(reg_rule)
                reg_target = _route_target(reg_rule)
                for idx, candidate in enumerate(desired_template["routing"]["rules"]):
                    if _rule_conditions(candidate) == reg_cond and _route_target(candidate) == reg_target:
                        desired_template["routing"]["rules"][idx] = reg_rule
                        break
                keys.add(_rule_key(reg_rule))
            if warp_tag is not None:
                keys.add(_rule_key(
                    transit_warp_route_rule(warp_tag) if inputs.warp_outbounds else transit_warp_block_rule(warp_tag)
                ))
            regular_outbound_tags = {outbound["tag"] for outbound in inputs.outbounds}
            for outbound_tag, p_tags in pinned_groups:
                rule = (
                    transit_pinned_route_rule(outbound_tag, p_tags)
                    if outbound_tag in regular_outbound_tags
                    else transit_pinned_block_rule(outbound_tag, p_tags)
                )
                keys.add(_rule_key(rule))
            for candidate in desired_template["routing"]["rules"]:
                rtag = candidate.get("ruleTag", "")
                if isinstance(rtag, str) and rtag.startswith((
                    TRANSIT_WARP_RU_BLOCKED_TAG,
                    TRANSIT_PINNED_RU_BLOCKED_PREFIX,
                )):
                    keys.add(_rule_key(candidate))
            order_state[TRANSIT_PHASE] = "active" if (inputs.outbounds or inputs.warp_outbounds) else "blocked"
            after.update({
                key: value for key, value in _observed_transit_objects(desired_template).items() if key in transit_keys
            })
        elif role == "exit" and inputs.warp_outbound is not None:
            observed_after = _observed_transit_objects(desired_template)
            if WARP_OUTBOUND_KEY in observed_after:
                after[WARP_OUTBOUND_KEY] = observed_after[WARP_OUTBOUND_KEY]
        final_rules = _rules_by_key(desired_template)
        after.update({key: rule for key, rule in final_rules.items() if key in keys})
        after[RULE_ORDER] = [key for key in final_rules if key in keys]
        after[DOMAIN_STRATEGY] = desired_template["routing"]["domainStrategy"]
        if role == "exit":
            after[DIRECT_DOMAIN_STRATEGY] = _direct_domain_strategy(desired_template)
        after.update(dns_after)

    if not (fresh or force):
        _check_drift(before, after, owned)
    return RolePlan(
        desired_template, changes,
        {"version": STATE_VERSION, "role": role, "files": inputs.files, "objects": _fingerprints(after)} | order_state,
    )
