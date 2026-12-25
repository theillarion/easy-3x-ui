"""Build empty inbounds and add them through the local panel."""

import json
import re
import secrets
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from setup3ui import ASSETS
from setup3ui.config import has_caddy_xhttp_l4, has_warp_inbound, reality_sni_names, reality_target_address
from setup3ui.host.docker import docker
from setup3ui.host.geo import country_flag
from setup3ui.panel.api import PanelAPI, PanelResponseUnavailable
from setup3ui.panel.pinned import PinnedExit, resolve_pinned_exits

KEY_COMMAND = 'set -- /app/bin/xray-linux-*; exec "$1" x25519'

LEGACY_SORT_INDEX = {
    "primary": 10,
    "cdn": 20,
    "failback": 30,
    "warp": 40,
    "pinned": 50,
    "pinned_failback": 60,
}


def _natural_key(label: str) -> tuple[str | int, ...]:
    return tuple(int(part) if part.isdigit() else part for part in re.split(r"([0-9]+)", label.lower()))


class SubscriptionOrder:
    """Assign independent ranges to groups, numbered nodes and local routes."""

    def __init__(self, config: Mapping[str, Any], exit_slugs: Iterable[str] = ()) -> None:
        label = host_remark(config.get("domain") or config.get("reality_address") or "")
        suffix = re.search(r"[0-9]+$", label)
        number = int(suffix[0]) if suffix else 0
        self.node = number if number < 1000 else 0
        self.direct = config.get("role") == "exit"
        slugs = sorted(exit_slugs, key=lambda s: (_natural_key(s), s))
        self.exits = {slug: i for i, slug in enumerate(slugs, 1)}
        backends = sorted(config.get("cdn") or (), key=lambda b: (b["provider"], b["edge"], b["port"]))
        self.cdns = {item["port"]: i for i, item in enumerate(backends, 1)}

    def index(self, kind: str, route: str | int | None = None) -> int:
        """Keep node and route ranks below the next group's lower bound."""
        group = LEGACY_SORT_INDEX[kind] // 10
        if self.direct and kind in ("primary", "failback"):
            group = 7 if kind == "primary" else 8
        rank = 0
        if isinstance(route, str):
            rank = self.exits[route]
        elif isinstance(route, int):
            rank = self.cdns.get(route, 1)
        return group * 100_000_000 + self.node * 100_000 + rank

    def apply(
        self, inbound: dict[str, Any], kind: str, route: str | int | None = None,
        *, previous: "SubscriptionOrder | None" = None,
    ) -> None:
        """Migrate only panel defaults and the previously generated index."""
        value = inbound.get("subSortIndex")
        if value in (None, 0, 1, LEGACY_SORT_INDEX[kind]) or (
            previous is not None and value == previous.index(kind, route)
        ):
            inbound["subSortIndex"] = self.index(kind, route)


def default_reality_tag(config: Mapping[str, Any], *, xhttp: bool) -> str:
    """Use the actual listener port and transport."""
    if xhttp:
        port = config["direct_xhttp_backend_port"] if has_caddy_xhttp_l4(config) else config["direct_xhttp_port"]
        return f"in-{port}-xhttp"
    port = config["reality_backend_port" if config["https"] == "caddy" else "reality_port"]
    return f"in-{port}-tcp"


def default_warp_tag(config: Mapping[str, Any]) -> str:
    """Use the dedicated local TCP REALITY listener port for AUTO WARP."""
    return f"in-{config['warp_backend_port']}-tcp-warp"


def host_remark(address: str) -> str:
    """Use the first label of the advertised hostname."""
    return address.split(".", 1)[0]


def pinned_host_remark(address: str, slug: str) -> str:
    """Build a transit-to-exit Host remark such as 'ru1→en1'."""
    return f"{host_remark(address)}→{slug}"


def cdn_host_remark(backend: Mapping[str, Any], config: Mapping[str, Any]) -> str:
    """Use the node's hostname label so CDN endpoints distinguish nodes like ru1/ru2."""
    for key in ("domain", "reality_address", "direct_xhttp_address"):
        value = config.get(key)
        if isinstance(value, str) and value.strip():
            return host_remark(value.strip())
    return host_remark(backend["edge"])


def inbound_remark(
    config: Mapping[str, Any], value: str, flags: dict[str, str], *, flag_host: str | None = None,
) -> str:
    """Resolve the same country once for remarks in this operation."""
    if "#FLAG" not in value:
        return value
    address = (
        flag_host
        or config.get("direct_xhttp_address")
        or config.get("reality_address")
        or config.get("domain")
        or config["panel_domain"]
    )
    if address not in flags:
        flags[address] = country_flag(address, Path(config["install_dir"]))
    return value.replace("#FLAG", flags[address])


def _template(
    name: str,
    config: Mapping[str, Any],
    *,
    network: str,
    security: str,
) -> dict[str, Any]:
    path = Path(config.get("inbound_templates", {}).get(name, ASSETS / "templates" / f"{name.replace('_', '-')}.json"))
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"Could not read inbound template {name} at {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Inbound template {name} at {path} must contain a JSON object.")
    stream = data.get("streamSettings")
    if (
        data.get("protocol") != "vless"
        or not isinstance(stream, dict)
        or (stream.get("network"), stream.get("security")) != (network, security)
    ):
        raise ValueError(f"Inbound template {name} at {path} must use VLESS, {network} and security {security}.")
    sections = [data.get("settings")]
    if network == "xhttp":
        sections.append(stream.get("xhttpSettings"))
    if security == "reality":
        reality = stream.get("realitySettings")
        sections.extend((reality, reality.get("settings") if isinstance(reality, dict) else None))
    else:
        proxies = stream.get("externalProxy")
        if not isinstance(proxies, list) or len(proxies) != 1 or not isinstance(proxies[0], dict):
            raise ValueError(f"Inbound template {name} at {path} must have one external proxy.")
    if any(not isinstance(section, dict) for section in sections):
        raise ValueError(f"Inbound template {name} at {path} is missing a settings object.")
    remark = data.get("remark")
    if not isinstance(remark, str) or not remark.strip():
        raise ValueError(f"Inbound template {name} at {path} must have a remark.")
    data["settings"]["clients"] = []
    return data


def _apply_role_sniffing(inbound: dict[str, Any], config: Mapping[str, Any]) -> None:
    if config.get("role") != "exit":
        return
    sniffing = inbound.get("sniffing")
    if not isinstance(sniffing, dict):
        sniffing = {}
    if not isinstance(sniffing.get("destOverride"), list) or not sniffing["destOverride"]:
        sniffing["destOverride"] = ["http", "tls", "quic"]
    sniffing["enabled"] = True
    sniffing["routeOnly"] = False
    inbound["sniffing"] = sniffing


def _reality(
    image: str,
    config: Mapping[str, Any],
    *,
    xhttp: bool,
    names: Sequence[str] | None = None,
    target: str | None = None,
    port: int | None = None,
    address: str | None = None,
    remark: str | None = None,
    tag: str | None = None,
    enable: bool | None = None,
    exclude_from_sub: bool | None = None,
    listen: str | None = None,
    proxy_remark: str | None = None,
) -> dict[str, Any]:
    name = "direct_xhttp" if xhttp else "reality"
    inbound = _template(name, config, network="xhttp" if xhttp else "tcp", security="reality")
    result = docker(
        "run",
        "--rm",
        "--network",
        "none",
        "--entrypoint",
        "/bin/sh",
        image,
        "-c",
        KEY_COMMAND,
        capture=True,
    )
    private = re.search(r"(?im)^Private\s*Key:\s*([\w-]{43})$", result.stdout)
    public = re.search(r"(?im)^(?:Public\s*Key|Password(?: \(PublicKey\))?):\s*([\w-]{43})$", result.stdout)
    if not private or not public:
        raise ValueError("Xray did not return a usable REALITY key pair.")
    use_caddy = config["https"] == "caddy"
    effective_names = list(names) if names is not None else reality_sni_names(config)
    effective_target = target if target is not None else reality_target_address(config)
    default_xhttp_port = config["direct_xhttp_backend_port"] if has_caddy_xhttp_l4(config) else config["direct_xhttp_port"]
    effective_port = (
        port
        if port is not None
        else (default_xhttp_port if xhttp else config["reality_backend_port" if use_caddy else "reality_port"])
    )
    effective_enable = enable if enable is not None else (bool(config.get("direct_xhttp_enabled", True)) if xhttp else True)
    effective_exclude = (
        exclude_from_sub
        if exclude_from_sub is not None
        else bool(config.get("direct_xhttp_exclude_from_sub" if xhttp else "reality_exclude_from_sub", False))
    )
    effective_listen = (
        listen
        if listen is not None
        else ("127.0.0.1" if (use_caddy and not xhttp) or (xhttp and has_caddy_xhttp_l4(config)) else "")
    )
    stream = inbound["streamSettings"]
    reality = stream["realitySettings"]
    reality.update(
        target=effective_target,
        serverNames=effective_names,
        privateKey=private.group(1),
        shortIds=[secrets.token_hex(8) for _ in range(8)],
    )
    reality["settings"].update(publicKey=public.group(1), serverName=effective_names[0])
    stream.pop("externalProxy", None)
    if xhttp:
        stream["xhttpSettings"]["path"] = config["direct_xhttp_path"]
    elif use_caddy:
        dest = address if address is not None else config["reality_address"]
        stream["externalProxy"] = [
            {"dest": dest, "port": 443, "forceTls": "same", "remark": proxy_remark or host_remark(dest)}
        ]
    inbound.update(
        enable=effective_enable,
        excludeFromSub=effective_exclude,
        remark=remark if remark is not None else config.get(f"{name}_remark", inbound["remark"]),
        tag=tag if tag is not None else config.get(f"{name}_tag", default_reality_tag(config, xhttp=xhttp)),
        listen=effective_listen,
        port=effective_port,
    )
    _apply_role_sniffing(inbound, config)
    return inbound


def _pinned_inbounds(
    image: str, config: Mapping[str, Any], pinned: PinnedExit,
    *, order: SubscriptionOrder | None = None,
) -> list[tuple[dict[str, Any], str | None]]:
    order = order or SubscriptionOrder(config, [pinned.slug])
    items: list[tuple[dict[str, Any], str | None]] = []
    target = f"127.0.0.1:{pinned.local_target_port}"
    if pinned.tcp_backend_port is not None and pinned.tcp_tag is not None:
        inbound = _reality(
            image,
            config,
            xhttp=False,
            names=[pinned.domain],
            target=target,
            port=pinned.tcp_backend_port,
            address=config["reality_address"],
            remark=pinned.tcp_remark,
            tag=pinned.tcp_tag,
            enable=pinned.tcp_enabled,
            exclude_from_sub=pinned.tcp_exclude_from_sub,
            listen="127.0.0.1",
            proxy_remark=pinned_host_remark(config["reality_address"], pinned.slug),
        )
        order.apply(inbound, "pinned", pinned.slug)
        items.append(
            (
                inbound,
                pinned.exit_address,
            )
        )
    if pinned.xhttp_backend_port is not None and pinned.xhttp_tag is not None:
        inbound = _reality(
            image,
            config,
            xhttp=True,
            names=[pinned.domain],
            target=target,
            port=pinned.xhttp_backend_port,
            remark=pinned.xhttp_remark,
            tag=pinned.xhttp_tag,
            enable=pinned.xhttp_enabled,
            exclude_from_sub=pinned.xhttp_exclude_from_sub,
            listen="127.0.0.1",
        )
        order.apply(inbound, "pinned_failback", pinned.slug)
        items.append(
            (
                inbound,
                pinned.exit_address,
            )
        )
    return items


def _warp_reality(image: str, config: Mapping[str, Any]) -> dict[str, Any]:
    inbound = _reality(
        image,
        config,
        xhttp=False,
        names=[config["warp_domain"]],
        target=f"127.0.0.1:{config['warp_local_target_port']}",
        port=config["warp_backend_port"],
        address=config["warp_address"],
        remark=config["warp_remark"],
        tag=config.get("warp_tag", default_warp_tag(config)),
        exclude_from_sub=False,
    )
    SubscriptionOrder(config).apply(inbound, "warp")
    return inbound


CDN_PROVIDER_LABELS = {
    "selectel": "Selectel",
    "yandex": "Yandex",
    "timeweb": "Timeweb",
    "vk": "VK",
    "beget": "Beget",
}


def default_cdn_remark(provider: str, *, role: str | None = None) -> str:
    """Return the default inbound remark for a CDN backend."""
    label = CDN_PROVIDER_LABELS.get(provider, provider.title())
    if role == "transit":
        return f"🇪🇺 AUTO 📱 MOBILE ({label})"
    return f"CDN ({label})"


def default_cdn_tag(backend: Mapping[str, Any]) -> str:
    """Distinguish a CDN listener using its local port and provider."""
    return f"in-{backend['port']}-xhttp-cdn-{backend['provider']}"


def build_cdn_inbound(
    backend: Mapping[str, Any], config: Mapping[str, Any], *, order: SubscriptionOrder | None = None,
) -> dict[str, Any]:
    """Build a local XHTTP CDN inbound dictionary from template and backend config."""
    inbound = _template(backend["provider"], config, network="xhttp", security="none")
    inbound.update(port=backend["port"], listen="127.0.0.1")
    stream = inbound["streamSettings"]
    stream["xhttpSettings"]["path"] = backend["path"]
    proxy = stream["externalProxy"][0]
    proxy["dest"] = backend["edge"]
    proxy.setdefault("port", 443)
    inbound["tag"] = backend.get("tag") or inbound.get("tag") or default_cdn_tag(backend)
    if "remark" in backend:
        inbound["remark"] = backend["remark"]
    elif config.get("role") == "transit" and backend["provider"] not in (config.get("inbound_templates") or {}):
        inbound["remark"] = default_cdn_remark(backend["provider"], role="transit")
    proxy["remark"] = cdn_host_remark(backend, config)
    (order or SubscriptionOrder(config)).apply(inbound, "cdn", backend["port"])
    _apply_role_sniffing(inbound, config)
    return inbound


_cdn = build_cdn_inbound


def _require_sniffing(tag: str, sniffing: object) -> None:
    if isinstance(sniffing, str):
        try:
            sniffing = json.loads(sniffing)
        except ValueError:
            sniffing = None
    options = sniffing.get("destOverride") if isinstance(sniffing, dict) else None
    if (
        not isinstance(sniffing, dict) or sniffing.get("enabled") is not True
        or not isinstance(options, list) or not all(isinstance(item, str) for item in options)
        or not {"http", "tls", "quic"}.issubset(options)
    ):
        raise ValueError(f"Transit client inbound {tag!r} must enable sniffing for http, tls and quic.")


def configured_inbound_tags(config: Mapping[str, Any], *, verify_sniffing: bool = False) -> list[str]:
    """Return the tags that the configured transports will use before keys are generated."""
    tags = []
    for name, xhttp in (("reality", False), ("direct_xhttp", True)):
        if config[name]:
            tags.append(config.get(f"{name}_tag", default_reality_tag(config, xhttp=xhttp)))
            if verify_sniffing:
                template = _template(name, config, network="xhttp" if xhttp else "tcp", security="reality")
                _require_sniffing(tags[-1], template.get("sniffing"))
    if has_warp_inbound(config):
        tags.append(config.get("warp_tag", default_warp_tag(config)))
        if verify_sniffing:
            template = _template("reality", config, network="tcp", security="reality")
            _require_sniffing(tags[-1], template.get("sniffing"))
    for pinned in resolve_pinned_exits(config, strict=False):
        if pinned.tcp_tag is not None:
            tags.append(pinned.tcp_tag)
            if verify_sniffing:
                template = _template("reality", config, network="tcp", security="reality")
                _require_sniffing(pinned.tcp_tag, template.get("sniffing"))
        if pinned.xhttp_tag is not None:
            tags.append(pinned.xhttp_tag)
            if verify_sniffing:
                template = _template("direct_xhttp", config, network="xhttp", security="reality")
                _require_sniffing(pinned.xhttp_tag, template.get("sniffing"))
    for backend in config["cdn"]:
        inbound = _cdn(backend, config)
        tags.append(inbound["tag"])
        if verify_sniffing:
            _require_sniffing(inbound["tag"], inbound.get("sniffing"))
    return tags


def disabled_configured_inbound_tags(config: Mapping[str, Any]) -> set[str]:
    """Return managed inbound tags intentionally configured with enable: false."""
    disabled: set[str] = set()
    if config.get("direct_xhttp") and not config.get("direct_xhttp_enabled", True):
        disabled.add(config.get("direct_xhttp_tag", default_reality_tag(config, xhttp=True)))
    for pinned in resolve_pinned_exits(config, strict=False):
        if pinned.tcp_tag is not None and not pinned.tcp_enabled:
            disabled.add(pinned.tcp_tag)
        if pinned.xhttp_tag is not None and not pinned.xhttp_enabled:
            disabled.add(pinned.xhttp_tag)
    return disabled


def verify_transit_inbounds(
    inbounds: object,
    tags: Sequence[str],
    *,
    require_expected: bool = True,
    allow_disabled: Sequence[str] | set[str] | frozenset[str] = (),
    exclude_tags: Sequence[str] | set[str] | frozenset[str] = (),
) -> list[str]:
    """Find all enabled (and explicitly allowed disabled) local client tags and verify sniffing."""
    if not isinstance(inbounds, list):
        raise ValueError("3x-ui did not return its inbounds.")
    allowed_disabled = set(allow_disabled)
    excluded = set(exclude_tags)
    local = {}
    for entry in inbounds:
        if not isinstance(entry, dict):
            raise ValueError("3x-ui returned an invalid inbound.")
        tag = entry.get("tag")
        if isinstance(tag, str) and tag in excluded:
            continue
        if (entry.get("enable") is not True and tag not in allowed_disabled) or entry.get("nodeId") is not None:
            continue
        if not isinstance(tag, str) or not tag:
            raise ValueError("3x-ui returned an enabled local inbound without a tag.")
        if tag == "api" and entry.get("protocol") in {"tunnel", "dokodemo-door"}:
            continue
        if tag == "api" or tag in local:
            raise ValueError(f"Transit client inbound {tag!r} has a reserved or duplicate tag.")
        _require_sniffing(tag, entry.get("sniffing"))
        local[tag] = entry
    expected = [tag for tag in tags if tag not in excluded]
    for tag in expected:
        if tag == "api" or (require_expected and tag not in local):
            raise ValueError(f"Transit client inbound {tag!r} is missing, disabled or remote.")
    return list(dict.fromkeys([*expected, *sorted(local)]))


def _hosts(api: PanelAPI, inbound_id: int) -> list[dict[str, Any]]:
    data = api.call(f"panel/api/hosts/byInbound/{inbound_id}", sensitive=True)
    if data is None:
        return []
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        raise ValueError(f"3x-ui did not return Hosts for inbound {inbound_id}.")
    return data


def prepare_host(
    api: PanelAPI, inbound_id: int, address: str, port: int, *, xhttp: bool, security: str = "same",
    previous_address: str | None = None, remark: str | None = None,
) -> tuple[str, dict[str, Any]] | None:
    """Prepare an idempotent change to a public endpoint on one inbound."""
    expected = {"remark": remark if remark is not None else host_remark(address), "isDisabled": False}
    if xhttp:
        expected["security"] = "same"
        expected["muxParams"] = '{"enabled":false}'
    hosts = _hosts(api, inbound_id)

    def has_endpoint(group: Mapping[str, Any], host: str) -> bool:
        addresses = group.get("hosts") or ()
        return f"{host}:{port}" in addresses or (host in addresses and group.get("port") == port)

    matches = [group for group in hosts if has_endpoint(group, address)]
    if len(matches) == 1 and all(matches[0].get(key) == value for key, value in expected.items()):
        return None
    if not matches and previous_address and previous_address != address:
        matches = [group for group in hosts if has_endpoint(group, previous_address)]
    if not matches:
        return "panel/api/hosts/add", expected | {
            "inboundIds": [inbound_id], "hosts": [address], "port": port, "security": security,
        }
    if len(matches) != 1 or matches[0].get("inboundIds") != [inbound_id] or len(matches[0].get("hosts") or ()) != 1:
        raise ValueError(f"Conflicting or shared Host for inbound {inbound_id} at {address}:{port}.")
    group = matches[0]
    group_id = group.get("groupId")
    if not isinstance(group_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", group_id):
        raise ValueError(f"3x-ui returned an invalid Host group for inbound {inbound_id}.")
    return f"panel/api/hosts/update/{group_id}", group | expected | {"hosts": [address], "port": port}


def write_host(api: PanelAPI, change: tuple[str, dict[str, Any]]) -> None:
    """Apply a prepared Host change and verify the resulting endpoint."""
    endpoint, body = change
    try:
        api.call(endpoint, body, sensitive=True, write=True)
    except PanelResponseUnavailable:
        # A timed-out write may already have reached the panel.
        pass
    inbound_id, = body["inboundIds"]
    address, = body["hosts"]
    xhttp = body.get("muxParams") == '{"enabled":false}'
    if prepare_host(api, inbound_id, address, body["port"], xhttp=xhttp, remark=body.get("remark")):
        raise ValueError(f"3x-ui did not retain the Host for inbound {inbound_id}.")


def add_inbound(
    api: PanelAPI, inbound: dict[str, Any], config: Mapping[str, Any], *, host_label: str | None = None,
) -> None:
    """Create an inbound and publish its direct XHTTP endpoint."""
    created = api.call("panel/api/inbounds/add", inbound, sensitive=True, write=True)
    stream = inbound["streamSettings"]
    if stream["network"] == "xhttp" and stream["security"] == "reality":
        if not isinstance(created, dict) or type(created.get("id")) is not int:
            raise ValueError("3x-ui did not return an ID for the direct XHTTP inbound.")
        change = prepare_host(
            api, created["id"], config["direct_xhttp_address"], config["direct_xhttp_port"], xhttp=True,
            remark=host_label,
        )
        if change:
            write_host(api, change)
    print(f"Added inbound {inbound['remark']} on port {inbound['port']}.")


def create_inbounds(api: PanelAPI, config: Mapping[str, Any], image: str) -> None:
    """Create independent inbounds without clients."""
    inbounds: list[tuple[dict[str, Any], str | None, str | None]] = []
    flags: dict[str, str] = {}
    tags = configured_inbound_tags(config)
    if "api" in tags or len(tags) != len(set(tags)):
        raise ValueError("Inbound tags must be unique and cannot use the reserved API tag.")
    exits = resolve_pinned_exits(config, strict=True)
    order = SubscriptionOrder(config, (item.slug for item in exits))
    for flag, xhttp in (("reality", False), ("direct_xhttp", True)):
        if config[flag]:
            inbound = _reality(image, config, xhttp=xhttp)
            order.apply(inbound, "failback" if xhttp else "primary")
            inbounds.append((inbound, None, None))
    if has_warp_inbound(config):
        inbounds.append((_warp_reality(image, config), None, None))
    for pinned in exits:
        xhttp_label = (
            pinned_host_remark(config["direct_xhttp_address"], pinned.slug)
            if "direct_xhttp_address" in config
            else None
        )
        for inbound, flag_host in _pinned_inbounds(image, config, pinned, order=order):
            is_xhttp = inbound["streamSettings"]["network"] == "xhttp"
            inbounds.append((inbound, flag_host, xhttp_label if is_xhttp else None))
    inbounds.extend((_cdn(backend, config, order=order), None, None) for backend in config["cdn"])
    for inbound, flag_host, host_label in inbounds:
        inbound["remark"] = inbound_remark(config, inbound["remark"], flags, flag_host=flag_host)
        add_inbound(api, inbound, config, host_label=host_label)
    if inbounds:
        api.call("panel/api/server/restartXrayService", {})
