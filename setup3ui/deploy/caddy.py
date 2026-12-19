"""Prepare the Caddy image and render routes for the panel, subscriptions, and XHTTP."""

import hashlib
import subprocess
from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

from setup3ui import ASSETS
from setup3ui.config import has_caddy_xhttp_l4, has_warp_inbound, is_local_reality, reality_sni_names
from setup3ui.host.docker import docker
from setup3ui.panel.pinned import resolve_pinned_exits

CADDY_IMAGE = "setup-3x-ui-caddy:2.11.7-l4"
CADDY_REGISTRY = "ghcr.io/theillarion/easy-3x-ui-caddy"


def prepare_caddy_image(image: str = CADDY_IMAGE, *, refresh: bool = False) -> None:
    """Use the published build for this Dockerfile, or build it locally."""
    if not refresh:
        try:
            docker("image", "inspect", image, capture=True)
        except subprocess.CalledProcessError:
            pass
        else:
            return

    recipe = (ASSETS / "Caddy.Dockerfile").read_bytes()
    digest = hashlib.sha256(recipe).hexdigest()
    published = f"{CADDY_REGISTRY}:sha256-{digest}"
    try:
        docker("pull", published, capture=True)
    except subprocess.CalledProcessError:
        print("Could not pull the Caddy image. Building it locally.", flush=True)
        pull = ("--pull",) if refresh else ()
        docker("build", *pull, "-t", image, "-", input_text=recipe.decode("utf-8"))
    else:
        docker("image", "tag", published, image)


def render_caddy(
    config: Mapping[str, Any],
    *,
    staging_local_target: tuple[str, int] | None = None,
    staging_warp_local_target: tuple[str, int] | None = None,
    staging_pinned_targets: Sequence[tuple[str, int]] = (),
) -> str:
    """Use public HTTPS for web services and forward REALITY as raw TCP."""
    transit_domain = config.get("domain") if config.get("role") == "transit" else None
    local_target = (
        (config["domain"], config["reality_local_target_port"])
        if is_local_reality(config)
        else staging_local_target
    )
    warp_enabled = has_warp_inbound(config)
    warp_target = (
        (config["warp_domain"], config["warp_local_target_port"])
        if warp_enabled
        else staging_warp_local_target
    )
    pinned = resolve_pinned_exits(config, strict=False)
    pinned_targets: list[tuple[str, int]] = [(item.domain, item.local_target_port) for item in pinned]
    seen_pinned = set(pinned_targets)
    for target in staging_pinned_targets:
        if target not in seen_pinned:
            pinned_targets.append(target)
            seen_pinned.add(target)
    xhttp_l4 = has_caddy_xhttp_l4(config)
    public_transit_site = bool(transit_domain and not is_local_reality(config))
    sections = [
        "{",
        "\temail " + config["email"],
        "\tservers :443 {",
        "\t\tprotocols h1 h2",
        "\t\tmax_header_size 64KB",
    ]
    if config["reality"]:
        l4_routes = [
            "\t\t\t\t@reality tls sni " + " ".join(reality_sni_names(config)),
            "\t\t\t\troute @reality {",
            f"\t\t\t\t\tproxy tcp/127.0.0.1:{config['reality_backend_port']}",
            "\t\t\t\t}",
        ]
        if warp_enabled:
            l4_routes.extend(
                (
                    f"\t\t\t\t@reality_warp tls sni {config['warp_domain']}",
                    "\t\t\t\troute @reality_warp {",
                    f"\t\t\t\t\tproxy tcp/127.0.0.1:{config['warp_backend_port']}",
                    "\t\t\t\t}",
                )
            )
        for index, item in enumerate(pinned):
            if item.tcp_backend_port is not None:
                l4_routes.extend(
                    (
                        f"\t\t\t\t@reality_pinned_{index} tls sni {item.domain}",
                        f"\t\t\t\troute @reality_pinned_{index} {{",
                        f"\t\t\t\t\tproxy tcp/127.0.0.1:{item.tcp_backend_port}",
                        "\t\t\t\t}",
                    )
                )
        sections.extend(
            (
                "\t\tlistener_wrappers {",
                "\t\t\tlayer4 {",
                *l4_routes,
                "\t\t\t}",
                "\t\t\ttls",
                "\t\t}",
            )
        )
    sections.append("\t}")
    if local_target is not None:
        sections.extend(
            (
                f"\tservers 127.0.0.1:{local_target[1]} {{",
                "\t\tprotocols h1 h2",
                "\t}",
            )
        )
    if warp_target is not None:
        sections.extend(
            (
                f"\tservers 127.0.0.1:{warp_target[1]} {{",
                "\t\tprotocols h1 h2",
                "\t}",
            )
        )
    for _, pinned_port in pinned_targets:
        sections.extend(
            (
                f"\tservers 127.0.0.1:{pinned_port} {{",
                "\t\tprotocols h1 h2",
                "\t}",
            )
        )
    if xhttp_l4:
        xhttp_routes = [
            "\t\t\t@xhttp_auto tls sni " + " ".join(reality_sni_names(config)),
            "\t\t\troute @xhttp_auto {",
            f"\t\t\t\tproxy tcp/127.0.0.1:{config['direct_xhttp_backend_port']}",
            "\t\t\t}",
        ]
        for index, item in enumerate(pinned):
            if item.xhttp_backend_port is not None:
                xhttp_routes.extend(
                    (
                        f"\t\t\t@xhttp_pinned_{index} tls sni {item.domain}",
                        f"\t\t\troute @xhttp_pinned_{index} {{",
                        f"\t\t\t\tproxy tcp/127.0.0.1:{item.xhttp_backend_port}",
                        "\t\t\t}",
                    )
                )
        sections.extend(
            (
                "\tlayer4 {",
                f"\t\t:{config['direct_xhttp_port']} {{",
                *xhttp_routes,
                "\t\t}",
                "\t}",
            )
        )
    sections.extend(
        (
            "}",
            "",
            "(public_tls) {",
            "\ttls {",
            "\t\tissuer acme {",
            "\t\t\tdisable_tlsalpn_challenge",
            "\t\t}",
            "\t}",
            "}",
        )
    )
    for kind in ("panel", "subscription"):
        sections.extend(
            (
                "",
                f"{config[f'{kind}_domain']} {{",
                "\timport public_tls",
                f"\treverse_proxy 127.0.0.1:{config[f'{kind}_port']}",
                "}",
            )
        )
    groups = defaultdict(list)
    for backend in config["cdn"]:
        groups[backend["origin"]].append(backend)
    for origin, backends in groups.items():
        sections.extend(("", f"{origin} {{", "\timport public_tls"))
        for index, backend in enumerate(backends):
            path = backend["path"]
            sections.extend(
                (
                    f"\t@xhttp{index} path {path} {path}/*",
                    f"\thandle @xhttp{index} {{",
                    "\t\theader {",
                    '\t\t\tCache-Control "no-store, no-cache"',
                    '\t\t\tCDN-Cache-Control "no-store"',
                    '\t\t\tX-Accel-Buffering "no"',
                    "\t\t}",
                    f"\t\treverse_proxy 127.0.0.1:{backend['port']} {{",
                    "\t\t\tflush_interval -1",
                    "\t\t}",
                    "\t}",
                )
            )
        sections.extend(
            ("\thandle {", "\t\troot * /srv", "\t\tfile_server", "\t}", "}")
        )
    if public_transit_site:
        sections.extend(
            (
                "",
                f"{transit_domain} {{",
                "\timport public_tls",
                "\troot * /srv",
                "\tfile_server",
                "}",
            )
        )
    if local_target is not None:
        target_domain, target_port = local_target
        if public_transit_site and target_domain == transit_domain:
            sections.extend(
                (
                    "",
                    f"https://:{target_port} {{",
                    "\tbind 127.0.0.1",
                    f"\t@site host {target_domain}",
                    "\thandle @site {",
                    "\t\troot * /srv",
                    "\t\tfile_server",
                    "\t}",
                    "\thandle {",
                    "\t\tabort",
                    "\t}",
                    "}",
                )
            )
        else:
            sections.extend(
                (
                    "",
                    f"http://{target_domain} {{",
                    "\tredir https://{host}{uri} 308",
                    "}",
                    "",
                    f"https://{target_domain}:{target_port} {{",
                    "\tbind 127.0.0.1",
                    "\timport public_tls",
                    "\troot * /srv",
                    "\tfile_server",
                    "}",
                )
            )
    for target_domain, target_port in [
        *([] if warp_target is None else [warp_target]),
        *pinned_targets,
    ]:
        sections.extend(
            (
                "",
                f"http://{target_domain} {{",
                "\tredir https://{host}{uri} 308",
                "}",
                "",
                f"https://{target_domain}:{target_port} {{",
                "\tbind 127.0.0.1",
                "\timport public_tls",
                "\troot * /srv",
                "\tfile_server",
                "}",
            )
        )
    return "\n".join(sections) + "\n"
