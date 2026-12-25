"""Read role inputs and assemble an Xray template without changing the panel."""

import hashlib
import json
from collections.abc import Collection, Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Never

from setup3ui import ASSETS
from setup3ui.config import has_warp_inbound, merge_config, role_asset_root, role_profile
from setup3ui.panel.inbounds import configured_inbound_tags, default_warp_tag
from setup3ui.panel.pinned import resolve_pinned_exits
from setup3ui.panel.vless import normalize_outbound
from setup3ui.panel.xui_settings import SettingValue, read_xui_settings

MATCHERS = {
    "domain", "ip", "port", "network", "sourceIP", "sourcePort", "localIP",
    "localPort", "user", "inboundTag", "protocol", "attrs", "process", "localOS", "vlessRoute",
}
TARGETS = ("outboundTag", "balancerTag")
SYSTEM_RULES = (
    {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
    {"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"},
    {"type": "field", "protocol": ["bittorrent"], "outboundTag": "blocked"},
)
ROLE_STRATEGIES = {"transit": "IPOnDemand", "exit": "IPIfNonMatch"}
EXIT_DIRECT_DOMAIN_STRATEGY = "ForceIPv4v6"
MASK = "[redacted]"
TRANSIT_BLOCK_TAG = "easy-3x-ui-transit-block"
TRANSIT_ROUTE_TAG = "easy-3x-ui-transit-route"
TRANSIT_WARP_BLOCK_TAG = "easy-3x-ui-transit-warp-block"
TRANSIT_WARP_ROUTE_TAG = "easy-3x-ui-transit-warp-route"
TRANSIT_WARP_RU_BLOCKED_TAG = "easy-3x-ui-transit-warp-ru-blocked"
TRANSIT_PINNED_BLOCK_PREFIX = "easy-3x-ui-transit-pinned-block-"
TRANSIT_PINNED_ROUTE_PREFIX = "easy-3x-ui-transit-pinned-route-"
TRANSIT_PINNED_RU_BLOCKED_PREFIX = "easy-3x-ui-transit-pinned-ru-blocked-"
EXIT_WARP_ROUTE_TAG = "easy-3x-ui-exit-warp-route"
XRAY_REVISION_PREFIX = "easy-3x-ui-revision-"
TRANSIT_PROBE_URL = "https://www.google.com/generate_204"


@dataclass
class RoleInputs:
    """Validated data read from the role's files."""

    rules: list[dict[str, Any]] = field(default_factory=list)
    dns: dict[str, Any] = field(default_factory=dict)
    outbounds: list[dict[str, Any]] = field(default_factory=list)
    xui_settings: dict[str, SettingValue] = field(default_factory=dict)
    files: dict[str, str] = field(default_factory=dict)
    warp_outbounds: list[dict[str, Any]] = field(default_factory=list)
    warp_outbound: dict[str, Any] | None = None


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key.")
        result[key] = value
    return result


def _invalid_constant(_literal: str) -> Never:
    raise ValueError("Invalid JSON number.")


def _json_object(text: str, label: str) -> dict[str, Any]:
    try:
        data = json.loads(text, object_pairs_hook=_unique_keys, parse_constant=_invalid_constant)
    except (ValueError, RecursionError):
        raise ValueError(f"{label} must contain valid JSON.") from None
    if not isinstance(data, dict):
        raise ValueError(f"{label} must contain a JSON object.")
    return data


def _json_file(path: Path, label: str, files: dict[str, str] | None = None) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
        text = raw.decode("utf-8")
    except (OSError, UnicodeError):
        raise ValueError(f"Could not read {label}.") from None
    if files is not None:
        files[label] = hashlib.sha256(raw).hexdigest()
    return _json_object(text, label)


def _asset_file(
    explicit: Mapping[str, Any], profile: Mapping[str, Any], root: Path, field_name: str, files: dict[str, str],
) -> dict[str, Any]:
    if field_name in explicit:
        return _json_file(Path(explicit[field_name]), field_name, files)
    value = profile.get(field_name)
    if not isinstance(value, str) or "\0" in value or Path(value).is_absolute():
        raise ValueError(f"The role profile must set {field_name} relative to its asset directory.")
    path = root / value
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError(f"{field_name} must stay inside its asset directory.")
    return _json_file(path, field_name, files)


def _tag(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip()) and not any(char in value for char in "\0\r\n")


def _rule_conditions(rule: Mapping[str, Any]) -> dict[str, Any]:
    # Xray accepts legacy spellings and gives the primary fields precedence when both are set.
    aliases = {"domain": rule.get("domains", rule.get("domain")), "sourceIP": rule.get("sourceIP", rule.get("source"))}
    conditions = {}
    for key in MATCHERS & (rule.keys() | aliases.keys()):
        value = aliases[key] if key in aliases else rule[key]
        if value:
            conditions[key] = sorted(value, key=_canonical_json) if isinstance(value, list) else value
    return conditions


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def rule_digest(rule: Mapping[str, Any]) -> str:
    """Identify a previously applied rule without storing its contents."""
    return hashlib.sha256(_canonical_json(rule).encode()).hexdigest()


def _routing_rules(value: object) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise ValueError("routing.rules must be a list.")
    for rule in value:
        if not isinstance(rule, dict) or rule.get("type", "field") != "field" or not _rule_conditions(rule):
            raise ValueError("Each routing rule must be a field rule with an effective condition.")
        targets = [rule[key] for key in TARGETS if key in rule]
        if len(targets) != 1 or not _tag(targets[0]):
            raise ValueError("Each routing rule needs one non-empty outboundTag or balancerTag.")
    return value


def _outbound(path: str, index: int, files: dict[str, str], *, field: str = "transit.outbound_files") -> dict[str, Any]:
    label = f"{field}[{index}]"
    outbound = _json_file(Path(path), label, files)
    if not _tag(outbound.get("tag")) or not _tag(outbound.get("protocol")):
        raise ValueError(f"{label} must define an outbound with a tag and protocol.")
    for section in ("settings", "streamSettings", "mux"):
        if section in outbound and not isinstance(outbound[section], dict):
            raise ValueError(f"{label} must contain an object in {section}.")
    return normalize_outbound(outbound)


def load_role_inputs(config: Mapping[str, Any]) -> RoleInputs:
    """Load panel settings and server Xray inputs from the selected files."""
    role = config.get("role", "none")
    root = role_asset_root(Path(config["install_dir"]))
    inputs = RoleInputs()
    if role != "none":
        inputs.xui_settings = read_xui_settings(root / "presets" / role / "xui-settings.yml")
    if "xui_settings_file" in config:
        inputs.xui_settings.update(read_xui_settings(Path(config["xui_settings_file"])))
    if role in {"none", "panel"}:
        return inputs
    profile = role_profile(role, root)
    routing = _asset_file(config, profile, root, "routing_file", inputs.files)
    if "domainStrategy" in routing and routing["domainStrategy"] != ROLE_STRATEGIES[role]:
        raise ValueError(f"routing_file domainStrategy must be {ROLE_STRATEGIES[role]} for {role}.")
    inputs.rules = _routing_rules(routing.get("rules"))
    if any(
        isinstance(rule.get("ruleTag"), str) and rule["ruleTag"].startswith(XRAY_REVISION_PREFIX)
        for rule in inputs.rules
    ):
        raise ValueError("routing_file uses an Xray revision ruleTag reserved by the installer.")
    inputs.dns = _asset_file(config, profile, root, "dns_file", inputs.files)
    if "servers" in inputs.dns and not isinstance(inputs.dns["servers"], list):
        raise ValueError("dns_file servers must be a list.")
    if role == "exit" and config.get("warp") and config.get("warp_outbound_file"):
        from setup3ui.panel.warp import read_warp_outbound_file

        warp_path = Path(config["warp_outbound_file"])
        inputs.warp_outbound = read_warp_outbound_file(warp_path, config["warp_endpoint"])
        inputs.files["warp_outbound_file"] = hashlib.sha256(warp_path.read_bytes()).hexdigest()
    if role == "transit":
        reserved = {
            TRANSIT_BLOCK_TAG, TRANSIT_ROUTE_TAG, TRANSIT_WARP_BLOCK_TAG,
            TRANSIT_WARP_ROUTE_TAG, TRANSIT_WARP_RU_BLOCKED_TAG,
        }
        reserved_prefixes = (
            TRANSIT_PINNED_BLOCK_PREFIX, TRANSIT_PINNED_ROUTE_PREFIX, TRANSIT_PINNED_RU_BLOCKED_PREFIX,
        )
        if any(
            rule.get("ruleTag") in reserved
            or (isinstance(rule.get("ruleTag"), str) and rule["ruleTag"].startswith(reserved_prefixes))
            for rule in inputs.rules
        ):
            raise ValueError("routing_file uses a transit ruleTag reserved by the installer.")
        inputs.outbounds = [
            _outbound(path, index, inputs.files) for index, path in enumerate(config["transit"]["outbound_files"])
        ]
        inputs.warp_outbounds = [
            _outbound(path, index, inputs.files, field="transit.warp_outbound_files")
            for index, path in enumerate(config["transit"].get("warp_outbound_files", ()))
        ]
        tags = [outbound["tag"] for outbound in [*inputs.outbounds, *inputs.warp_outbounds]]
        if len(set(tags)) != len(tags):
            raise ValueError("Transit outbound tags must be unique.")
        resolve_pinned_exits(config, outbounds=inputs.outbounds, strict=True)
    return inputs


def _route_target(rule: Mapping[str, Any]) -> tuple[str | None, str | None]:
    return rule.get("outboundTag"), rule.get("balancerTag")


def _conflict(
    message: str, current: Mapping[str, Any], requested: Mapping[str, Any],
    visible: Collection[str], *, forceable: bool = True,
) -> ValueError:
    def preview(record: Mapping[str, Any]) -> str:
        fields = {}
        for key, value in record.items():
            if key not in visible:
                fields[key] = MASK
            elif isinstance(value, list):
                fields[key] = [item if isinstance(item, (str, int)) else MASK for item in value]
            else:
                fields[key] = value if isinstance(value, (str, int)) else MASK
        return _canonical_json(fields)

    if forceable:
        message += " Use --force-role-conflicts to replace the conflicting configuration."
    return ValueError(f"{message}\n- {preview(current)}\n+ {preview(requested)}")


RULE_CONFLICT_FIELDS = {
    "ruleTag", "inboundTag", "outboundTag", "balancerTag", "domain", "domains", "ip", "source", "sourceIP",
    "port", "network", "protocol", "enabled",
}


def _combine_rules(rules: Sequence[dict[str, Any]], *, force_conflicts: bool) -> list[dict[str, Any]]:
    combined: dict[tuple[str, tuple[str | None, str | None] | None], dict[str, Any]] = {}
    for rule in rules:
        conditions = _canonical_json(_rule_conditions(rule))
        # Disabled rules cannot compete with live routes. Deduplicate them only by exact target.
        key = (conditions, _route_target(rule) if rule.get("enabled") is False else None)
        existing = combined.get(key)
        if existing is not None and _route_target(existing) != _route_target(rule) and not force_conflicts:
            raise _conflict(
                "Conflicting routing rules have the same conditions and different targets.",
                rule, existing, RULE_CONFLICT_FIELDS,
            )
        combined.setdefault(key, rule)
    return list(combined.values())


def _upsert_balancer(
    balancers: list[dict[str, Any]], tag: str, selector: list[str], *, force_conflicts: bool,
) -> None:
    desired = {"tag": tag, "selector": selector, "fallbackTag": "blocked", "strategy": {"type": "leastPing"}}
    for index, existing in enumerate(balancers):
        if existing.get("tag") == tag:
            if existing != desired and not force_conflicts:
                raise _conflict(
                    "The transit balancing configuration conflicts with an existing balancer.",
                    existing, desired, {"tag", "selector", "fallbackTag"},
                )
            balancers[index] = desired
            return
    balancers.append(desired)


def _add_transit_outbounds(
    template: dict[str, Any], inputs: RoleInputs, *, force_conflicts: bool,
    runtime_outbound_tags: Collection[str],
) -> None:
    outbounds = template.setdefault("outbounds", [])
    regular_tags = [outbound["tag"] for outbound in inputs.outbounds]
    warp_tags = [outbound["tag"] for outbound in inputs.warp_outbounds]
    all_transit = [*inputs.outbounds, *inputs.warp_outbounds]
    tags = [*regular_tags, *warp_tags]
    if any(w.startswith(r) or r.startswith(w) for r in regular_tags for w in warp_tags):
        raise ValueError("Transit outbound tags in outbound_files and warp_outbound_files must not share a prefix.")
    if {"direct", "blocked", "api"}.intersection(tags):
        raise ValueError("A transit outbound uses a system tag.")
    for outbound in all_transit:
        if outbound["tag"] in runtime_outbound_tags:
            raise _conflict(
                "A transit outbound tag conflicts with a runtime subscription outbound.",
                {"tag": outbound["tag"]}, outbound, {"tag", "protocol"}, forceable=False,
            )
        for index, previous in enumerate(outbounds):
            if previous.get("tag") == outbound["tag"]:
                if previous != outbound and not force_conflicts:
                    raise _conflict(
                        "A transit outbound conflicts with an existing outbound.", previous, outbound,
                        {"tag", "protocol"},
                    )
                outbounds[index] = outbound
                break
        else:
            outbounds.append(outbound)
    all_tags = {outbound.get("tag", "") for outbound in outbounds}.union(runtime_outbound_tags)
    for other in sorted(all_tags - set(tags)):
        overlapping = next((tag for tag in tags if other.startswith(tag)), None)
        if overlapping is not None:
            raise _conflict(
                "Transit outbound prefixes match an unrelated outbound.",
                {"tag": other}, {"tag": overlapping}, {"tag"}, forceable=False,
            )
    routing = template["routing"]
    balancers = routing.setdefault("balancers", [])
    if regular_tags:
        _upsert_balancer(balancers, "proxy", regular_tags, force_conflicts=force_conflicts)
    if warp_tags:
        _upsert_balancer(balancers, "proxy-warp", warp_tags, force_conflicts=force_conflicts)
    observatory = template.setdefault("observatory", {
        "probeURL": TRANSIT_PROBE_URL, "probeInterval": "5s", "enableConcurrency": True,
    })
    selectors = observatory.get("subjectSelector", [])
    observatory["subjectSelector"] = list(dict.fromkeys([*selectors, *tags]))


def _add_exit_warp_outbound(
    template: dict[str, Any], warp_outbound: dict[str, Any], *, force_conflicts: bool,
) -> None:
    outbounds = template.setdefault("outbounds", [])
    for index, previous in enumerate(outbounds):
        if previous.get("tag") == warp_outbound["tag"]:
            if previous != warp_outbound and not force_conflicts:
                raise _conflict(
                    "The exit WARP outbound conflicts with an existing outbound.",
                    previous, warp_outbound, {"tag", "protocol"},
                )
            outbounds[index] = warp_outbound
            return
    outbounds.insert(1, warp_outbound)


def transit_block_rule(tags: Sequence[str]) -> dict[str, Any]:
    """Block all client traffic without affecting the panel API or its own probes."""
    return {"type": "field", "inboundTag": list(tags), "outboundTag": "blocked", "ruleTag": TRANSIT_BLOCK_TAG}


def transit_route_rule(tags: Sequence[str]) -> dict[str, Any]:
    """Use the leastPing balancer after the role's earlier routing matches."""
    return {"type": "field", "inboundTag": list(tags), "balancerTag": "proxy", "ruleTag": TRANSIT_ROUTE_TAG}


def transit_warp_block_rule(tag: str) -> dict[str, Any]:
    """Block AUTO WARP client traffic until a WARP exit outbound is active."""
    return {"type": "field", "inboundTag": [tag], "outboundTag": "blocked", "ruleTag": TRANSIT_WARP_BLOCK_TAG}


def transit_warp_route_rule(tag: str) -> dict[str, Any]:
    """Route AUTO WARP client traffic through the proxy-warp balancer."""
    return {"type": "field", "inboundTag": [tag], "balancerTag": "proxy-warp", "ruleTag": TRANSIT_WARP_ROUTE_TAG}


def pinned_rule_id(outbound_tag: str) -> str:
    """Return a stable short hash for one pinned exit outbound tag."""
    return rule_digest({"outbound": outbound_tag})[:16]


def transit_pinned_block_rule(outbound_tag: str, tags: Sequence[str]) -> dict[str, Any]:
    """Block pinned-exit client traffic when its target exit outbound is unavailable."""
    return {
        "type": "field",
        "inboundTag": list(tags),
        "outboundTag": "blocked",
        "ruleTag": f"{TRANSIT_PINNED_BLOCK_PREFIX}{pinned_rule_id(outbound_tag)}",
    }


def transit_pinned_route_rule(outbound_tag: str, tags: Sequence[str]) -> dict[str, Any]:
    """Route pinned-exit client traffic directly to its target exit outbound."""
    return {
        "type": "field",
        "inboundTag": list(tags),
        "outboundTag": outbound_tag,
        "ruleTag": f"{TRANSIT_PINNED_ROUTE_PREFIX}{pinned_rule_id(outbound_tag)}",
    }


def pinned_client_groups(
    config: Mapping[str, Any], outbounds: Sequence[Mapping[str, Any]], client_tags: Sequence[str],
) -> list[tuple[str, list[str]]]:
    """Pair each pinned exit outbound with the matching tags present in client_tags."""
    if not outbounds or len(outbounds) != len((config.get("transit") or {}).get("outbound_files", ())):
        resolved = resolve_pinned_exits(config, strict=False)
    else:
        resolved = resolve_pinned_exits(config, outbounds=outbounds, strict=False)
    present = set(client_tags)
    groups: list[tuple[str, list[str]]] = []
    for item in resolved:
        matched = [tag for tag in item.inbound_tags if tag in present]
        if matched:
            groups.append((item.outbound_tag, matched))
    return groups


def with_transit_block(template: Mapping[str, Any], tags: Sequence[str]) -> dict[str, Any]:
    """Make the blocking rule the first client match without changing the template in place."""
    guarded = deepcopy(dict(template))
    rules = guarded["routing"]["rules"]
    api = next((rule for rule in rules if _rule_conditions(rule) == {"inboundTag": ["api"]}
                and _route_target(rule) == ("api", None)), None)
    if api is None:
        raise ValueError("The Xray template must contain the API routing rule.")
    guarded["routing"]["rules"] = [api, transit_block_rule(tags), *(
        rule for rule in rules if rule is not api and rule.get("ruleTag") != TRANSIT_BLOCK_TAG
    )]
    return guarded


def _validate_targets(
    template: Mapping[str, Any], *, pending_rules: Sequence[dict[str, Any]] = (),
    runtime_outbound_tags: Collection[str] = (),
) -> None:
    outbound_tags = {item.get("tag") for item in template.get("outbounds", [])}
    outbound_tags.update({template.get(key, {}).get("tag") for key in ("api", "metrics")})
    outbound_tags.update(runtime_outbound_tags)
    balancer_tags = {item.get("tag") for item in template["routing"].get("balancers", [])}
    _check_targets(template["routing"]["rules"], outbound_tags, balancer_tags)
    _check_targets(pending_rules, outbound_tags, balancer_tags | {"proxy", "proxy-warp"})


def _check_targets(
    rules: Sequence[dict[str, Any]], outbound_tags: set[str | None], balancer_tags: set[str | None],
) -> None:
    for rule in rules:
        if "outboundTag" in rule and rule["outboundTag"] not in outbound_tags:
            raise ValueError("A routing rule references an unknown outboundTag.")
        if "balancerTag" in rule and rule["balancerTag"] not in balancer_tags:
            raise ValueError("A routing rule references an unknown balancerTag.")


def _exit_direct_outbound(outbound: Mapping[str, Any]) -> dict[str, Any]:
    if outbound.get("tag") != "direct" or outbound.get("protocol") != "freedom":
        raise ValueError("The exit role requires a freedom direct outbound.")
    updated = deepcopy(dict(outbound))
    stream = updated.get("streamSettings")
    if stream is None:
        stream = {}
    elif not isinstance(stream, dict):
        raise ValueError("The exit direct outbound must use an object in streamSettings.")
    sockopt = stream.get("sockopt")
    if sockopt is None:
        sockopt = {}
    elif not isinstance(sockopt, dict):
        raise ValueError("The exit direct outbound must use an object in streamSettings.sockopt.")
    sockopt["domainStrategy"] = EXIT_DIRECT_DOMAIN_STRATEGY
    stream["sockopt"] = sockopt
    updated["streamSettings"] = stream
    return updated


def build_xray_template(
    base: Mapping[str, Any],
    config: Mapping[str, Any],
    inputs: RoleInputs,
    client_tags: Sequence[str],
    *,
    previously_managed: Collection[str] = (),
    force_conflicts: bool = False,
    block_clients: bool = False,
    runtime_outbound_tags: Collection[str] = (),
) -> dict[str, Any]:
    """Build the merged template. The caller supplies actual tags for a deployed panel."""
    template = deepcopy(dict(base))
    role = config["role"]
    if role not in ROLE_STRATEGIES:
        return template
    if not any(outbound.get("tag") == "blocked" and outbound.get("protocol") == "blackhole"
               for outbound in template.get("outbounds", [])):
        raise ValueError("The Xray template must contain the blocked blackhole outbound.")
    routing = template.get("routing", {})
    rules = _routing_rules(routing.get("rules", []))
    api_rule = next((rule for rule in rules if _rule_conditions(rule) == {"inboundTag": ["api"]}
                     and _route_target(rule) == ("api", None)), None)
    if api_rule is None:
        raise ValueError("The Xray template must contain the API routing rule.")
    system_rules = [api_rule]
    for fallback in SYSTEM_RULES[1:]:
        existing = next((
            rule for rule in rules if rule.get("enabled") is not False
            and _rule_conditions(rule) == _rule_conditions(fallback) and _route_target(rule) == _route_target(fallback)
        ), fallback)
        system_rules.append(deepcopy(existing))
    manual = [rule for rule in rules if rule_digest(rule) not in previously_managed]
    role_rules = deepcopy(inputs.rules)
    for rule in [*manual, *role_rules]:
        if rule.get("enabled") is False:
            continue
        conditions = _rule_conditions(rule)
        for system_rule in system_rules:
            if conditions == _rule_conditions(system_rule) and _route_target(rule) != _route_target(system_rule):
                raise _conflict(
                    "A routing rule conflicts with a system routing rule.", rule, system_rule,
                    RULE_CONFLICT_FIELDS, forceable=False,
                )
    routing["domainStrategy"] = ROLE_STRATEGIES[role]
    template["routing"] = routing
    terminal = []
    pending_rules = []
    if role == "transit":
        if not client_tags or len(set(client_tags)) != len(client_tags) or "api" in client_tags:
            raise ValueError("Transit needs unique client inbound tags distinct from the API tag.")
        warp_tag = (config.get("warp_tag") or default_warp_tag(config)) if has_warp_inbound(config) else None
        pinned_groups = pinned_client_groups(config, inputs.outbounds, client_tags)
        pinned_tag_set = {tag for _, group in pinned_groups for tag in group}
        regular_tags = [tag for tag in client_tags if tag != warp_tag and tag not in pinned_tag_set]
        regular_outbound_tags = {outbound["tag"] for outbound in inputs.outbounds}
        has_any_exits = bool(inputs.outbounds or inputs.warp_outbounds)
        if has_any_exits:
            _add_transit_outbounds(
                template, deepcopy(inputs), force_conflicts=force_conflicts, runtime_outbound_tags=runtime_outbound_tags,
            )
        if regular_tags:
            if block_clients or not inputs.outbounds:
                system_rules.insert(1, {"type": "field", "inboundTag": regular_tags, "outboundTag": "blocked"})
            else:
                terminal.append({"type": "field", "inboundTag": regular_tags, "balancerTag": "proxy"})
        active_pinned = [
            (outbound_tag, p_tags)
            for outbound_tag, p_tags in pinned_groups
            if not block_clients and outbound_tag in regular_outbound_tags
        ]
        active_warp = warp_tag is not None and not block_clients and bool(inputs.warp_outbounds)
        if active_warp or active_pinned:
            expanded_rules: list[dict[str, Any]] = []
            warp_ru_count = 0
            pinned_ru_counts: dict[str, int] = {}
            for rule in role_rules:
                if (
                    rule.get("enabled") is not False
                    and _route_target(rule) == (None, "proxy")
                    and "inboundTag" not in rule
                ):
                    if active_warp:
                        suffix = "" if warp_ru_count == 0 else f"-{warp_ru_count}"
                        warp_ru_count += 1
                        expanded_rules.append(
                            deepcopy(rule)
                            | {
                                "inboundTag": [warp_tag],
                                "balancerTag": "proxy-warp",
                                "ruleTag": f"{TRANSIT_WARP_RU_BLOCKED_TAG}{suffix}",
                            }
                        )
                    for outbound_tag, p_tags in active_pinned:
                        count = pinned_ru_counts.get(outbound_tag, 0)
                        suffix = "" if count == 0 else f"-{count}"
                        pinned_ru_counts[outbound_tag] = count + 1
                        copied = deepcopy(rule)
                        copied.pop("balancerTag", None)
                        expanded_rules.append(
                            copied
                            | {
                                "inboundTag": list(p_tags),
                                "outboundTag": outbound_tag,
                                "ruleTag": f"{TRANSIT_PINNED_RU_BLOCKED_PREFIX}{pinned_rule_id(outbound_tag)}{suffix}",
                            }
                        )
                expanded_rules.append(rule)
            role_rules = expanded_rules
        if warp_tag is not None:
            if block_clients or not inputs.warp_outbounds:
                system_rules.insert(1, transit_warp_block_rule(warp_tag))
            else:
                terminal.append(transit_warp_route_rule(warp_tag))
        for outbound_tag, p_tags in pinned_groups:
            if block_clients or outbound_tag not in regular_outbound_tags:
                system_rules.insert(1, transit_pinned_block_rule(outbound_tag, p_tags))
            else:
                terminal.append(transit_pinned_route_rule(outbound_tag, p_tags))
        if not has_any_exits:
            pending_rules = role_rules
            role_rules = []
    elif not template.get("outbounds") or template["outbounds"][0].get("tag") != "direct":
        raise ValueError("The exit role requires direct as the first Xray outbound.")
    else:
        template["outbounds"][0] = _exit_direct_outbound(template["outbounds"][0])
        if inputs.warp_outbound is not None:
            _add_exit_warp_outbound(template, deepcopy(inputs.warp_outbound), force_conflicts=force_conflicts)
            if isinstance(config.get("warp_exit_client"), Mapping):
                terminal.append({
                    "type": "field",
                    "user": [config["warp_exit_client"]["name"]],
                    "outboundTag": "warp",
                    "ruleTag": EXIT_WARP_ROUTE_TAG,
                })
    for term in terminal:
        conditions = _rule_conditions(term)
        matches = [
            rule for rule in [*role_rules, *manual]
            if rule.get("enabled") is not False and _rule_conditions(rule) == conditions
        ]
        if not force_conflicts:
            for rule in matches:
                if _route_target(rule) != _route_target(term):
                    raise _conflict(
                        "A routing rule conflicts with the generated transit catch-all.", rule, term,
                        RULE_CONFLICT_FIELDS,
                    )
        role_rules = [rule for rule in role_rules if rule not in matches]
        manual = [rule for rule in manual if rule not in matches]
    routing["rules"] = _combine_rules([*system_rules, *role_rules, *manual, *terminal], force_conflicts=force_conflicts)
    if inputs.dns and (role == "exit" or inputs.outbounds or inputs.warp_outbounds):
        template["dns"] = merge_config(template.get("dns") or {}, deepcopy(inputs.dns))
    _validate_targets(template, pending_rules=pending_rules, runtime_outbound_tags=runtime_outbound_tags)
    return template


def render_xray_template(config: Mapping[str, Any], inputs: RoleInputs) -> dict[str, Any]:
    """Render the stock template with proposed transports and redact outbound details."""
    base = _json_file(ASSETS / "xray-default.json", "the stock Xray template")
    tags = configured_inbound_tags(config, verify_sniffing=True) if config["role"] == "transit" else ()
    effective_inputs = inputs
    if config.get("role") == "exit" and config.get("warp") and inputs.warp_outbound is None:
        from setup3ui.panel.warp import placeholder_warp_outbound

        effective_inputs = RoleInputs(
            rules=inputs.rules,
            dns=inputs.dns,
            outbounds=inputs.outbounds,
            xui_settings=inputs.xui_settings,
            files=inputs.files,
            warp_outbounds=inputs.warp_outbounds,
            warp_outbound=placeholder_warp_outbound(config["warp_endpoint"]),
        )
    template = build_xray_template(base, config, effective_inputs, tags)
    private_tags = {item["tag"] for item in [*effective_inputs.outbounds, *effective_inputs.warp_outbounds]}
    if effective_inputs.warp_outbound is not None:
        private_tags.add(effective_inputs.warp_outbound["tag"])
    for outbound in template.get("outbounds", []):
        if outbound.get("tag") in private_tags:
            for key in outbound.keys() - {"tag", "protocol"}:
                outbound[key] = MASK
    return template
