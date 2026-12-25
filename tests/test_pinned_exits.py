"""Unit tests for F-005 pinned transit exits, Caddy :8443 L4, and FAILBACK defaults."""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import MagicMock, patch

import yaml

from setup3ui import ASSETS
from setup3ui.config import has_caddy_xhttp_l4, has_pinned_exits, port_plan, read_config, validate_config
from setup3ui.deploy import caddy, reconfigure
from setup3ui.host import geo
from setup3ui.panel import inbounds as xray_inbounds
from setup3ui.panel.managed_inbounds import panel_host_changes
from setup3ui.panel.pinned import resolve_pinned_exits
from setup3ui.panel.role_state import plan_role
from setup3ui.panel.roles import (
    TRANSIT_PINNED_BLOCK_PREFIX,
    TRANSIT_PINNED_ROUTE_PREFIX,
    TRANSIT_PINNED_RU_BLOCKED_PREFIX,
    build_xray_template,
    load_role_inputs,
)


class PinnedExitsUnitTests(TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="3xui-pinned-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.exit1 = self.root / "en1.json"
        self.exit2 = self.root / "de1.json"
        self.exit1.write_text(
            json.dumps({
                "tag": "ru1-en1",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "en1.example.org", "port": 443, "users": [{"id": "u1"}]}]},
            }),
            encoding="utf-8",
        )
        self.exit2.write_text(
            json.dumps({
                "tag": "ru1-de1",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "de1.example.org", "port": 443, "users": [{"id": "u2"}]}]},
            }),
            encoding="utf-8",
        )
        self.base = json.loads((ASSETS / "xray-default.json").read_text(encoding="utf-8"))

    def _transit_cfg(self, **overrides) -> dict:
        raw = {
            "role": "transit",
            "domain": "ru1.example.org",
            "email": "ops@example.org",
            "install_dir": str(self.root / "install"),
            "transit": {"outbound_files": [str(self.exit1), str(self.exit2)]},
        }
        return validate_config(raw | overrides)

    def test_failback_defaults_and_config_validation(self) -> None:
        exit_cfg = validate_config({
            "role": "exit",
            "domain": "en1.example.org",
            "email": "ops@example.org",
            "reality_sni": ["www.cloudflare.com"],
            "warp": False,
        })
        self.assertFalse(exit_cfg["direct_xhttp_enabled"])
        self.assertTrue(exit_cfg["reality_exclude_from_sub"])
        self.assertTrue(exit_cfg["direct_xhttp_exclude_from_sub"])

        tcfg = self._transit_cfg()
        self.assertTrue(tcfg["direct_xhttp_enabled"])
        self.assertFalse(tcfg["reality_exclude_from_sub"])
        self.assertFalse(tcfg["direct_xhttp_exclude_from_sub"])
        self.assertTrue(tcfg["pinned_exits_enabled"])
        self.assertFalse(tcfg["pinned_exits_failback_enabled"])
        self.assertTrue(tcfg["pinned_exits_failback_exclude_from_sub"])
        self.assertEqual(tcfg["direct_xhttp_backend_port"], 8446)
        self.assertTrue(has_caddy_xhttp_l4(tcfg))
        self.assertTrue(has_pinned_exits(tcfg))

        plans = port_plan(tcfg)
        self.assertEqual(plans["Caddy XHTTP L4"], 8443)
        self.assertEqual(plans["Direct XHTTP REALITY"], 8446)
        self.assertEqual(plans["Pinned en1 TCP REALITY"], 8450)
        self.assertEqual(plans["Pinned en1 XHTTP REALITY"], 8451)
        self.assertEqual(plans["Pinned en1 local target"], 9450)
        self.assertEqual(plans["Pinned de1 TCP REALITY"], 8452)
        self.assertEqual(plans["Pinned de1 XHTTP REALITY"], 8453)
        self.assertEqual(plans["Pinned de1 local target"], 9451)

        # Legacy installed config files preserve pre-F-005 state until upgraded.
        legacy_exit = self.root / "legacy-exit.yml"
        legacy_exit.write_text(
            yaml.safe_dump({
                "role": "exit", "https": "caddy", "domain": "en1.example.org", "email": "ops@example.org",
                "reality": True, "direct_xhttp": True, "reality_sni": ["www.cloudflare.com"], "warp": False,
            }),
            encoding="utf-8",
        )
        legacy_exit_cfg = read_config(legacy_exit, False, installed=True)
        self.assertTrue(legacy_exit_cfg["direct_xhttp_enabled"])
        self.assertFalse(legacy_exit_cfg["reality_exclude_from_sub"])
        self.assertFalse(legacy_exit_cfg["direct_xhttp_exclude_from_sub"])

        legacy_transit = self.root / "legacy-transit.yml"
        legacy_transit.write_text(
            yaml.safe_dump({
                "role": "transit", "https": "caddy", "domain": "ru1.example.org", "email": "ops@example.org",
                "reality": True, "direct_xhttp": True, "transit": {"outbound_files": [str(self.exit1)]},
            }),
            encoding="utf-8",
        )
        legacy_transit_cfg = read_config(legacy_transit, False, installed=True)
        self.assertFalse(legacy_transit_cfg["pinned_exits_enabled"])
        self.assertFalse(legacy_transit_cfg["pinned_exits_failback_exclude_from_sub"])

        # pinned_exits_enabled: false normalizes role default without error.
        no_pinned = self._transit_cfg(pinned_exits_enabled=False)
        self.assertFalse(no_pinned["pinned_exits_failback_exclude_from_sub"])

        # Invalid options rejected.
        for bad, pattern in (
            ({"role": "exit", "domain": "e.example.org", "email": "ops@example.org", "pinned_exits_enabled": True}, "requires the transit role"),
            ({"role": "exit", "domain": "e.example.org", "email": "ops@example.org", "pinned_exits_failback_exclude_from_sub": True}, "requires the transit role"),
            ({"role": "exit", "domain": "e.example.org", "email": "ops@example.org", "reality_exclude_from_sub": "yes"}, "must be true or false"),
            ({"role": "exit", "domain": "e.example.org", "email": "ops@example.org", "direct_xhttp_exclude_from_sub": "yes"}, "must be true or false"),
            ({"role": "transit", "https": "certbot", "domain": "ru1.example.org", "email": "ops@example.org", "reality": True, "pinned_exits_enabled": True, "transit": {"outbound_files": [str(self.exit1)]}}, "requires role: transit with https: caddy"),
            ({"role": "transit", "domain": "ru1.example.org", "email": "ops@example.org", "pinned_exits_enabled": False, "pinned_exits_failback_enabled": True, "transit": {"outbound_files": [str(self.exit1)]}}, "requires pinned_exits_enabled: true"),
            ({"role": "transit", "domain": "ru1.example.org", "email": "ops@example.org", "pinned_exits_enabled": False, "pinned_exits_failback_exclude_from_sub": True, "transit": {"outbound_files": [str(self.exit1)]}}, "requires pinned_exits_enabled: true"),
            ({"role": "transit", "domain": "ru1.example.org", "email": "ops@example.org", "pinned_exits_failback_exclude_from_sub": "yes", "transit": {"outbound_files": [str(self.exit1)]}}, "must be true or false"),
            ({"role": "transit", "domain": "ru1.example.org", "email": "ops@example.org", "pinned_exits": [{"exit": "unknown-exit", "slug": "alt"}], "transit": {"outbound_files": [str(self.exit1)]}}, "unknown transit outbound"),
            ({"role": "transit", "domain": "ru1.example.org", "email": "ops@example.org", "pinned_exits": [{"exit": "ru1-en1", "exclude_from_sub": "yes"}], "transit": {"outbound_files": [str(self.exit1)]}}, "must be true or false"),
            ({"role": "transit", "domain": "ru1.example.org", "email": "ops@example.org", "pinned_exits": [{"exit": "ru1-en1", "failback_exclude_from_sub": "yes"}], "transit": {"outbound_files": [str(self.exit1)]}}, "must be true or false"),
            ({"role": "transit", "domain": "ru1.example.org", "email": "ops@example.org", "pinned_exits": [{"exit": "ru1-en1", "domain": "ru1.example.org"}], "transit": {"outbound_files": [str(self.exit1)]}}, "conflicts with domain"),
        ):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, pattern):
                validate_config(bad)

    def test_resolve_pinned_exits_ip_fallback_and_overrides(self) -> None:
        ip_exit = self.root / "ip-exit.json"
        ip_exit.write_text(
            json.dumps({
                "tag": "NL_Exit_01",
                "protocol": "socks",
                "settings": {"servers": [{"address": "198.51.100.10", "port": 1080}]},
            }),
            encoding="utf-8",
        )
        cfg = self._transit_cfg(
            transit={"outbound_files": [str(self.exit1), str(ip_exit)]},
            pinned_exits=[{
                "exit": "NL_Exit_01",
                "remark": "🇳🇱 TRANSIT-2 сервер",
                "failback_remark": "🇳🇱 TRANSIT-2 FAILBACK сервер",
                "failback_enabled": True,
            }],
        )
        resolved = resolve_pinned_exits(cfg, strict=True)
        self.assertEqual([item.slug for item in resolved], ["en1", "nl-exit-01"])
        self.assertEqual(resolved[1].domain, "nl-exit-01.ru1.example.org")
        self.assertEqual(resolved[1].tcp_remark, "🇳🇱 TRANSIT-2 сервер")
        self.assertTrue(resolved[1].xhttp_enabled)
        self.assertFalse(resolved[0].xhttp_enabled)

    def test_render_caddy_multiplexes_443_and_8443_and_stages_targets(self) -> None:
        cfg = self._transit_cfg()
        rendered = caddy.render_caddy(cfg)
        self.assertIn("@reality_pinned_0 tls sni en1.ru1.example.org", rendered)
        self.assertIn("proxy tcp/127.0.0.1:8450", rendered)
        self.assertIn("@reality_pinned_1 tls sni de1.ru1.example.org", rendered)
        self.assertIn("proxy tcp/127.0.0.1:8452", rendered)
        self.assertIn("\tlayer4 {\n\t\t:8443 {", rendered)
        self.assertIn("@xhttp_auto tls sni ru1.example.org", rendered)
        self.assertIn("proxy tcp/127.0.0.1:8446", rendered)
        self.assertIn("@xhttp_pinned_0 tls sni en1.ru1.example.org", rendered)
        self.assertIn("proxy tcp/127.0.0.1:8451", rendered)
        self.assertIn("https://en1.ru1.example.org:9450 {", rendered)
        self.assertIn("https://de1.ru1.example.org:9451 {", rendered)

        legacy_cfg = self._transit_cfg(pinned_exits_enabled=False)
        staged = caddy.render_caddy(legacy_cfg, staging_pinned_targets=[("en1.ru1.example.org", 9450)])
        self.assertNotIn("layer4 {\n\t\t:8443", staged)
        self.assertIn("https://en1.ru1.example.org:9450 {", staged)

    def test_transit_xray_routing_and_disabled_inbound_verification(self) -> None:
        cfg = self._transit_cfg()
        inputs = load_role_inputs(cfg)
        tags = xray_inbounds.configured_inbound_tags(cfg, verify_sniffing=True)
        self.assertEqual(
            tags,
            ["in-8444-tcp", "in-8446-xhttp", "in-8450-tcp-en1", "in-8451-xhttp-en1", "in-8452-tcp-de1", "in-8453-xhttp-de1"],
        )
        self.assertEqual(
            xray_inbounds.disabled_configured_inbound_tags(cfg),
            {"in-8451-xhttp-en1", "in-8453-xhttp-de1"},
        )

        # Disabled pinned failback inbounds are accepted when explicitly allowed.
        entries = [
            {
                "tag": tag,
                "enable": tag not in {"in-8451-xhttp-en1", "in-8453-xhttp-de1"},
                "nodeId": None,
                "protocol": "vless",
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            }
            for tag in tags
        ]
        self.assertEqual(
            xray_inbounds.verify_transit_inbounds(
                entries, tags, allow_disabled=xray_inbounds.disabled_configured_inbound_tags(cfg),
            ),
            tags,
        )

        tpl = build_xray_template(self.base, cfg, inputs, tags)
        rules = tpl["routing"]["rules"]
        pinned_ru_indices = [
            i for i, r in enumerate(rules)
            if str(r.get("ruleTag", "")).startswith(TRANSIT_PINNED_RU_BLOCKED_PREFIX)
        ]
        generic_proxy_ru_idx = next(
            i for i, r in enumerate(rules)
            if r.get("balancerTag") == "proxy" and "domain" in r
        )
        self.assertEqual(len(pinned_ru_indices), 2)
        self.assertTrue(all(idx < generic_proxy_ru_idx for idx in pinned_ru_indices))
        self.assertEqual(rules[pinned_ru_indices[0]]["outboundTag"], "ru1-en1")
        self.assertEqual(rules[pinned_ru_indices[1]]["outboundTag"], "ru1-de1")

        # RU direct rules remain global for all inbounds.
        ru_direct_idx = next(
            i for i, r in enumerate(rules)
            if r.get("outboundTag") == "direct" and any("category-ru" in d for d in (r.get("domain") or []))
        )
        self.assertGreater(ru_direct_idx, generic_proxy_ru_idx)
        self.assertNotIn("inboundTag", rules[ru_direct_idx])

        # Terminal rules route each pinned group to its outboundTag.
        pinned_terminals = [
            r for r in rules if str(r.get("ruleTag", "")).startswith(TRANSIT_PINNED_ROUTE_PREFIX)
        ]
        self.assertEqual(
            [(r["outboundTag"], r["inboundTag"]) for r in pinned_terminals],
            [
                ("ru1-en1", ["in-8450-tcp-en1", "in-8451-xhttp-en1"]),
                ("ru1-de1", ["in-8452-tcp-de1", "in-8453-xhttp-de1"]),
            ],
        )

        # Fail-closed block_clients=True blocks all pinned tags too.
        blocked = build_xray_template(self.base, cfg, inputs, tags, block_clients=True)
        pinned_blocks = [
            r for r in blocked["routing"]["rules"]
            if str(r.get("ruleTag", "")).startswith(TRANSIT_PINNED_BLOCK_PREFIX)
        ]
        self.assertEqual(len(pinned_blocks), 2)
        self.assertTrue(all(r["outboundTag"] == "blocked" for r in pinned_blocks))

        # plan_role tracks pinned rules in role state cleanly.
        planned = plan_role(cfg, inputs, self.base, {"subEnable": True}, {}, fresh=True, client_tags=tags)
        self.assertEqual(planned.state["transitPhase"], "active")

    def test_geo_multi_host_cache_and_panel_hosts(self) -> None:
        install_dir = self.root / "geo-dir"
        install_dir.mkdir()
        with (
            patch.object(geo, "_public_address", side_effect=["198.51.100.1", "203.0.113.2", "198.51.100.1"]),
            patch.object(geo, "_country", side_effect=["DK", "DE", None]),
        ):
            self.assertEqual(geo.country_flag("en1.example.org", install_dir), "🇩🇰")
            self.assertEqual(geo.country_flag("de1.example.org", install_dir), "🇩🇪")
            # Cached entry for first host is preserved!
            self.assertEqual(geo.country_flag("en1.example.org", install_dir), "🇩🇰")

        panel_cfg = validate_config({
            "role": "panel",
            "domain": "example.org",
            "email": "ops@example.org",
            "subscription_hosts": [{
                "node": "RU1",
                "address": "ru1.example.org",
                "tcp_inbound_port": 8444,
                "tcp_port": 443,
                "xhttp_inbound_port": 8446,
                "xhttp_port": 8443,
                "pinned_tcp_inbound_ports": [8450],
                "pinned_xhttp_inbound_ports": [8451],
            }],
        })
        api = MagicMock()
        api.call.side_effect = [
            [{"id": 3, "name": "RU1", "transitive": False}],
            [
                {"id": 5, "nodeId": 3, "port": 8444, "protocol": "vless", "tag": "in-8444-tcp", "streamSettings": '{"network":"tcp","security":"reality"}'},
                {"id": 6, "nodeId": 3, "port": 8446, "protocol": "vless", "tag": "in-8446-xhttp", "streamSettings": '{"network":"xhttp","security":"reality"}'},
                {"id": 7, "nodeId": 3, "port": 8450, "protocol": "vless", "tag": "in-8450-tcp-en1", "streamSettings": '{"network":"tcp","security":"reality","realitySettings":{"serverNames":["en1.ru1.example.org"]}}'},
                {"id": 8, "nodeId": 3, "port": 8451, "protocol": "vless", "tag": "in-8451-xhttp-en1", "streamSettings": '{"network":"xhttp","security":"reality"}'},
            ],
            [], [], [], [],
        ]
        changes = panel_host_changes(api, panel_cfg)
        self.assertEqual(len(changes), 4)
        self.assertEqual(changes[0][1]["remark"], "ru1")
        self.assertEqual(changes[1][1]["remark"], "ru1")
        self.assertEqual(changes[1][1]["port"], 8443)
        self.assertEqual(changes[2][1]["remark"], "ru1→en1")
        self.assertEqual(changes[2][1]["port"], 443)
        self.assertEqual(changes[3][1]["remark"], "ru1")
        self.assertEqual(changes[3][1]["port"], 8443)

        # write_host retains custom remark such as ru1→en1.
        host_api = MagicMock()
        host_api.call.side_effect = [
            {},
            [{"hosts": ["ru1.example.org"], "port": 443, "remark": "ru1→en1", "isDisabled": False}],
        ]
        xray_inbounds.write_host(
            host_api,
            ("panel/api/hosts/add", {"inboundIds": [7], "hosts": ["ru1.example.org"], "port": 443, "remark": "ru1→en1", "isDisabled": False, "security": "same"}),
        )

    def test_reconfigure_migrates_legacy_transit_to_f005(self) -> None:
        install_dir = self.root / "install"
        install_dir.mkdir()
        (install_dir / "caddy-config").mkdir()
        (install_dir / "db").mkdir()
        (install_dir / "www").mkdir()
        (install_dir / "www" / "index.html").write_bytes(b"ok")
        shutil.copytree(ASSETS / "roles", install_dir / "roles")
        shutil.copytree(ASSETS / "presets", install_dir / "presets")
        (install_dir / "compose.yml").write_text(
            yaml.safe_dump({"services": {"panel": {"image": "ghcr.io/mhsanaei/3x-ui:v3.13.0"}}}),
            encoding="utf-8",
        )
        old_cfg = validate_config({
            "role": "transit",
            "domain": "ru1.example.org",
            "email": "ops@example.org",
            "install_dir": str(install_dir),
            "pinned_exits_enabled": False,
            "transit": {"outbound_files": [str(self.exit1)]},
        })
        new_cfg = validate_config({
            "role": "transit",
            "domain": "ru1.example.org",
            "email": "ops@example.org",
            "install_dir": str(install_dir),
            "transit": {"outbound_files": [str(self.exit1)]},
        })
        (install_dir / "caddy-config" / "Caddyfile").write_text(caddy.render_caddy(old_cfg), encoding="utf-8")
        (install_dir / "config.yml").write_text(yaml.safe_dump(old_cfg), encoding="utf-8")

        entries = [
            {
                "id": 1, "tag": "in-8444-tcp", "remark": old_cfg["reality_remark"], "protocol": "vless", "port": 8444, "listen": "127.0.0.1", "enable": True,
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
                "settings": {"clients": []},
                "streamSettings": {
                    "network": "tcp", "security": "reality",
                    "realitySettings": {"privateKey": "k1", "shortIds": ["s1"], "serverNames": ["ru1.example.org"], "target": "127.0.0.1:9443", "settings": {"serverName": "ru1.example.org"}},
                    "externalProxy": [{"dest": "ru1.example.org", "port": 443}],
                },
            },
            {
                "id": 2, "tag": "in-8443-xhttp", "remark": old_cfg["direct_xhttp_remark"], "protocol": "vless", "port": 8443, "listen": "", "enable": True,
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
                "settings": {"clients": []},
                "streamSettings": {
                    "network": "xhttp", "security": "reality",
                    "realitySettings": {"privateKey": "k2", "shortIds": ["s2"], "serverNames": ["ru1.example.org"], "target": "127.0.0.1:9443", "settings": {"serverName": "ru1.example.org"}},
                    "xhttpSettings": {"path": "/"},
                },
            },
        ]
        api = MagicMock()

        def fake_api(endpoint, body=None, **_kwargs):
            if endpoint == "panel/api/inbounds/list":
                return entries
            if endpoint == "panel/api/hosts/byInbound/1":
                return [{"hosts": ["ru1.example.org"], "port": 443, "remark": "ru1", "security": "same", "isDisabled": False}]
            if endpoint == "panel/api/hosts/byInbound/2":
                return [{"hosts": ["ru1.example.org"], "port": 8443, "remark": "ru1", "security": "same", "isDisabled": False, "muxParams": '{"enabled":false}'}]
            if endpoint.startswith("panel/api/inbounds/update/"):
                inbound_id = int(endpoint.rsplit("/", 1)[-1])
                for idx, item in enumerate(entries):
                    if item["id"] == inbound_id:
                        entries[idx] = body
            return {}

        api.call.side_effect = fake_api
        fake_update = MagicMock()
        fake_update.changes_xray = True
        fake_update.changes_settings = False
        fake_update.previous = {}
        fake_update.plan.state = {}
        fake_update.plan.template = self.base
        fake_transit = MagicMock()
        fake_transit.update = fake_update
        fake_transit.transition = True
        fake_transit.tags = ["in-8444-tcp", "in-8446-xhttp", "in-8450-tcp-en1", "in-8451-xhttp-en1"]
        fake_transit.exits = frozenset(["ru1-en1"])

        with (
            patch.object(reconfigure, "_login", return_value=api),
            patch.object(reconfigure, "check_dns"),
            patch.object(reconfigure, "tcp_listeners", return_value=[]),
            patch.object(reconfigure, "compose"),
            patch.object(reconfigure, "backup_installation", return_value=self.root / "backup"),
            patch.object(reconfigure, "settings", return_value={"subEnable": "true"}),
            patch.object(reconfigure, "verify_local_reality_target") as verify_local,
            patch.object(reconfigure, "_panel_health"),
            patch.object(reconfigure, "_xray_from_api", return_value=(self.base, "https://www.google.com/generate_204", [])),
            patch.object(reconfigure, "check_xray"),
            patch.object(reconfigure, "write_xray"),
            patch.object(reconfigure, "verify_blocked"),
            patch.object(reconfigure, "verify_running_inbounds"),
            patch.object(reconfigure, "prepare_transit", return_value=fake_transit),
            patch.object(reconfigure, "apply_transit", return_value=fake_update),
            patch.object(reconfigure, "finish_role"),
            patch("setup3ui.panel.inbounds.docker", return_value=MagicMock(stdout="PrivateKey: " + "a" * 43 + "\nPassword (PublicKey): " + "b" * 43)),
            patch("setup3ui.panel.inbounds.country_flag", return_value="🇩🇰"),
        ):
            reconfigure.apply_config(install_dir, old_cfg, new_cfg, {}, interactive=False)

        verify_local.assert_called_once_with("en1.ru1.example.org", 9450, install_dir / "www")
        self.assertEqual(entries[1]["listen"], "127.0.0.1")
        self.assertEqual(entries[1]["port"], 8446)
        self.assertEqual(entries[1]["tag"], "in-8446-xhttp")
        caddy_text = (install_dir / "caddy-config" / "Caddyfile").read_text(encoding="utf-8")
        self.assertIn("layer4 {\n\t\t:8443 {", caddy_text)
        self.assertIn("@reality_pinned_0 tls sni en1.ru1.example.org", caddy_text)

    def test_exclude_from_sub_inbound_builders_and_reconfigure_retention(self) -> None:
        exit_cfg = validate_config({
            "role": "exit",
            "domain": "en1.example.org",
            "email": "ops@example.org",
            "reality_sni": ["www.cloudflare.com"],
            "warp": False,
        })
        warp_transit_cfg = self._transit_cfg(
            reality_exclude_from_sub=True,
            transit={"outbound_files": [str(self.exit1)], "warp_outbound_files": [str(self.exit2)]},
            pinned_exits=[{
                "exit": "ru1-en1",
                "exclude_from_sub": True,
                "failback_exclude_from_sub": False,
            }],
        )
        key_stdout = "PrivateKey: " + "a" * 43 + "\nPassword (PublicKey): " + "b" * 43
        with patch("setup3ui.panel.inbounds.docker", return_value=MagicMock(stdout=key_stdout)):
            exit_tcp = xray_inbounds._reality("img", exit_cfg, xhttp=False)
            exit_xhttp = xray_inbounds._reality("img", exit_cfg, xhttp=True)
            warp_ib = xray_inbounds._warp_reality("img", warp_transit_cfg)
            pinned = resolve_pinned_exits(warp_transit_cfg, strict=True)
            pinned_items = xray_inbounds._pinned_inbounds("img", warp_transit_cfg, pinned[0])

        self.assertTrue(exit_tcp["enable"])
        self.assertTrue(exit_tcp["excludeFromSub"])
        self.assertFalse(exit_xhttp["enable"])
        self.assertTrue(exit_xhttp["excludeFromSub"])
        self.assertFalse(warp_ib["excludeFromSub"])
        self.assertEqual(pinned_items[0][0]["streamSettings"]["externalProxy"][0]["remark"], "ru1→en1")
        self.assertTrue(pinned_items[0][0]["excludeFromSub"])
        self.assertFalse(pinned_items[1][0]["excludeFromSub"])

        # Reconfigure updates excludeFromSub both False -> True and True -> False and verifies retention.
        install_dir = self.root / "reconf-excl"
        install_dir.mkdir()
        (install_dir / "caddy-config").mkdir()
        (install_dir / "db").mkdir()
        shutil.copytree(ASSETS / "roles", install_dir / "roles")
        shutil.copytree(ASSETS / "presets", install_dir / "presets")
        current = validate_config({
            "role": "exit", "https": "caddy", "domain": "en1.example.org", "email": "ops@example.org",
            "reality": True, "direct_xhttp": True, "install_dir": str(install_dir),
            "reality_sni": ["www.microsoft.com"], "exit_client": False, "warp": False,
            "reality_exclude_from_sub": False, "direct_xhttp_exclude_from_sub": True,
        })
        desired = validate_config({
            "role": "exit", "https": "caddy", "domain": "en1.example.org", "email": "ops@example.org",
            "reality": True, "direct_xhttp": True, "install_dir": str(install_dir),
            "reality_sni": ["www.microsoft.com"], "exit_client": False, "warp": False,
            "reality_exclude_from_sub": True, "direct_xhttp_exclude_from_sub": False,
        })
        (install_dir / "caddy-config" / "Caddyfile").write_text(caddy.render_caddy(current), encoding="utf-8")
        (install_dir / "config.yml").write_text(yaml.safe_dump(current), encoding="utf-8")
        entries = [
            {
                "id": 1, "tag": "in-8444-tcp", "remark": current["reality_remark"], "protocol": "vless",
                "port": 8444, "listen": "127.0.0.1", "enable": True, "excludeFromSub": False,
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": False},
                "settings": {"clients": []},
                "streamSettings": {
                    "network": "tcp", "security": "reality",
                    "realitySettings": {"privateKey": "k1", "shortIds": ["s1"], "serverNames": ["www.microsoft.com"], "target": "www.microsoft.com:443", "settings": {"serverName": "www.microsoft.com"}},
                    "externalProxy": [{"dest": "en1.example.org", "port": 443}],
                },
            },
            {
                "id": 2, "tag": "in-8443-xhttp", "remark": current["direct_xhttp_remark"], "protocol": "vless",
                "port": 8443, "listen": "", "enable": False, "excludeFromSub": True,
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": False},
                "settings": {"clients": []},
                "streamSettings": {
                    "network": "xhttp", "security": "reality",
                    "realitySettings": {"privateKey": "k2", "shortIds": ["s2"], "serverNames": ["www.microsoft.com"], "target": "www.microsoft.com:443", "settings": {"serverName": "www.microsoft.com"}},
                    "xhttpSettings": {"path": "/"},
                },
            },
        ]
        api = MagicMock()
        drop_retention = False

        def fake_api(endpoint, body=None, **_kwargs):
            if endpoint == "panel/api/inbounds/list":
                if drop_retention:
                    return [{**item, "excludeFromSub": False} if item["id"] == 1 else item for item in entries]
                return entries
            if endpoint == "panel/api/hosts/byInbound/1":
                return [{"hosts": ["en1.example.org"], "port": 443, "remark": "en1", "security": "same", "isDisabled": False}]
            if endpoint == "panel/api/hosts/byInbound/2":
                return [{"hosts": ["en1.example.org"], "port": 8443, "remark": "en1", "security": "same", "isDisabled": False, "muxParams": '{"enabled":false}'}]
            if endpoint.startswith("panel/api/inbounds/update/"):
                inbound_id = int(endpoint.rsplit("/", 1)[-1])
                for idx, item in enumerate(entries):
                    if item["id"] == inbound_id:
                        entries[idx] = body
            return {}

        api.call.side_effect = fake_api
        fake_update = MagicMock(changes_xray=False, changes_settings=False, previous={"role": "exit"})
        fake_update.plan.state = {"role": "exit"}
        fake_update.plan.template = self.base
        with (
            patch.object(reconfigure, "_login", return_value=api),
            patch.object(reconfigure, "check_dns"),
            patch.object(reconfigure, "tcp_listeners", return_value=[]),
            patch.object(reconfigure, "compose"),
            patch.object(reconfigure, "backup_installation", return_value=self.root / "backup2"),
            patch.object(reconfigure, "_panel_health"),
            patch.object(reconfigure, "prepare_role", return_value=fake_update),
            patch.object(reconfigure, "finish_role"),
            patch.object(reconfigure, "verify_running_xray"),
        ):
            reconfigure.apply_config(install_dir, current, desired, {}, interactive=False)
        self.assertTrue(entries[0]["excludeFromSub"])
        self.assertFalse(entries[1]["excludeFromSub"])

        # Retention failure when panel drops excludeFromSub triggers rollback/ValueError.
        drop_retention = True
        entries[0]["excludeFromSub"] = False
        entries[1]["excludeFromSub"] = True
        (install_dir / "config.yml").write_text(yaml.safe_dump(current), encoding="utf-8")
        with (
            patch.object(reconfigure, "_login", return_value=api),
            patch.object(reconfigure, "check_dns"),
            patch.object(reconfigure, "tcp_listeners", return_value=[]),
            patch.object(reconfigure, "compose"),
            patch.object(reconfigure, "backup_installation", return_value=self.root / "backup2"),
            patch.object(reconfigure, "restore_snapshot"),
            patch.object(reconfigure, "_panel_health"),
            patch.object(reconfigure, "prepare_role", return_value=fake_update),
            patch.object(reconfigure, "finish_role"),
            self.assertRaisesRegex(ValueError, "excludeFromSub"),
        ):
            reconfigure.apply_config(install_dir, current, desired, {}, interactive=False)

    def test_reconfigure_allows_pinned_exit_outbound_tag_rename_with_same_slug(self) -> None:
        install_dir = self.root / "reconf-slug"
        install_dir.mkdir()
        (install_dir / "caddy-config").mkdir()
        (install_dir / "db").mkdir()
        shutil.copytree(ASSETS / "roles", install_dir / "roles")
        shutil.copytree(ASSETS / "presets", install_dir / "presets")

        renamed_exit1 = self.root / "transit-en1.json"
        renamed_exit1.write_text(
            json.dumps({
                "tag": "transit-en1",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "en1.example.org", "port": 443, "users": [{"id": "u1"}]}]},
            }),
            encoding="utf-8",
        )
        old_cfg = validate_config({
            "role": "transit", "domain": "ru1.example.org", "email": "ops@example.org",
            "install_dir": str(install_dir), "transit": {"outbound_files": [str(self.exit1)]},
        })
        new_cfg = validate_config({
            "role": "transit", "domain": "ru1.example.org", "email": "ops@example.org",
            "install_dir": str(install_dir), "transit": {"outbound_files": [str(renamed_exit1)]},
        })
        (install_dir / "caddy-config" / "Caddyfile").write_text(caddy.render_caddy(old_cfg), encoding="utf-8")
        (install_dir / "config.yml").write_text(yaml.safe_dump(old_cfg), encoding="utf-8")

        entries = [
            {
                "id": 1, "tag": "in-8444-tcp", "remark": old_cfg["reality_remark"], "protocol": "vless",
                "port": 8444, "listen": "127.0.0.1", "enable": True, "excludeFromSub": False,
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
                "settings": {"clients": []},
                "streamSettings": {
                    "network": "tcp", "security": "reality",
                    "realitySettings": {"privateKey": "k1", "shortIds": ["s1"], "serverNames": ["ru1.example.org"], "target": "127.0.0.1:9443", "settings": {"serverName": "ru1.example.org"}},
                    "externalProxy": [{"dest": "ru1.example.org", "port": 443, "remark": "ru1"}],
                },
            },
            {
                "id": 2, "tag": "in-8446-xhttp", "remark": old_cfg["direct_xhttp_remark"], "protocol": "vless",
                "port": 8446, "listen": "127.0.0.1", "enable": True, "excludeFromSub": False,
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
                "settings": {"clients": []},
                "streamSettings": {
                    "network": "xhttp", "security": "reality",
                    "realitySettings": {"privateKey": "k2", "shortIds": ["s2"], "serverNames": ["ru1.example.org"], "target": "127.0.0.1:9443", "settings": {"serverName": "ru1.example.org"}},
                    "xhttpSettings": {"path": "/"},
                },
            },
            {
                "id": 3, "tag": "in-8450-tcp-en1", "remark": "🇩🇰 TRANSIT сервер", "protocol": "vless",
                "port": 8450, "listen": "127.0.0.1", "enable": True, "excludeFromSub": False,
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
                "settings": {"clients": []},
                "streamSettings": {
                    "network": "tcp", "security": "reality",
                    "realitySettings": {"privateKey": "k3", "shortIds": ["s3"], "serverNames": ["en1.ru1.example.org"], "target": "127.0.0.1:9450", "settings": {"serverName": "en1.ru1.example.org"}},
                    "externalProxy": [{"dest": "ru1.example.org", "port": 443, "remark": "ru1→en1"}],
                },
            },
            {
                "id": 4, "tag": "in-8451-xhttp-en1", "remark": "🇩🇰 TRANSIT FAILBACK сервер", "protocol": "vless",
                "port": 8451, "listen": "127.0.0.1", "enable": False, "excludeFromSub": True,
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
                "settings": {"clients": []},
                "streamSettings": {
                    "network": "xhttp", "security": "reality",
                    "realitySettings": {"privateKey": "k4", "shortIds": ["s4"], "serverNames": ["en1.ru1.example.org"], "target": "127.0.0.1:9450", "settings": {"serverName": "en1.ru1.example.org"}},
                    "xhttpSettings": {"path": "/"},
                },
            },
        ]
        api = MagicMock()
        api.call.side_effect = lambda ep, *_a, **_k: (
            entries if ep == "panel/api/inbounds/list"
            else [{"hosts": ["ru1.example.org"], "port": 443, "remark": "ru1→en1" if ep.endswith("/3") else "ru1", "security": "same", "isDisabled": False}]
            if "/hosts/byInbound/" in ep and ep.rsplit("/", 1)[-1] in {"1", "3"}
            else [{"hosts": ["ru1.example.org"], "port": 8443, "remark": "ru1→en1" if ep.endswith("/4") else "ru1", "security": "same", "isDisabled": False, "muxParams": '{"enabled":false}'}]
            if "/hosts/byInbound/" in ep
            else {}
        )
        fake_update = MagicMock(changes_xray=True, changes_settings=False, previous={}, plan=MagicMock(state={}, template=self.base))
        fake_transit = MagicMock(update=fake_update, transition=True, tags=["in-8444-tcp", "in-8446-xhttp", "in-8450-tcp-en1", "in-8451-xhttp-en1"], exits=frozenset(["transit-en1"]))

        with (
            patch.object(reconfigure, "_login", return_value=api),
            patch.object(reconfigure, "check_dns"),
            patch.object(reconfigure, "tcp_listeners", return_value=[]),
            patch.object(reconfigure, "compose"),
            patch.object(reconfigure, "backup_installation", return_value=self.root / "backup-slug"),
            patch.object(reconfigure, "settings", return_value={"subEnable": "true"}),
            patch.object(reconfigure, "_panel_health"),
            patch.object(reconfigure, "prepare_transit", return_value=fake_transit),
            patch.object(reconfigure, "apply_transit", return_value=fake_update) as apply_transit_mock,
            patch.object(reconfigure, "finish_role"),
            patch.object(reconfigure, "verify_running_xray"),
            patch("setup3ui.panel.inbounds.country_flag", return_value="🇩🇰"),
        ):
            reconfigure.apply_config(install_dir, old_cfg, new_cfg, {}, interactive=False)
        apply_transit_mock.assert_called_once()
        self.assertFalse(any(c.args[0].startswith("panel/api/inbounds/add") for c in api.call.call_args_list))

    def test_pinned_validation_and_edge_cases(self) -> None:
        from setup3ui.panel.pinned import extract_outbound_address, validate_pinned_overrides

        self.assertIsNone(extract_outbound_address({}))
        self.assertIsNone(extract_outbound_address({"settings": {"vnext": []}}))
        self.assertEqual(extract_outbound_address({"settings": {"vnext": [{"address": " en1.example.org "}]}}), "en1.example.org")
        self.assertEqual(extract_outbound_address({"settings": {"address": " en2.example.org "}}), "en2.example.org")

        for bad in (
            "not-a-list",
            ["not-a-dict"],
            [{"exit": "a"}, {"exit": "a"}],
            [{"exit": "a", "slug": "BAD_SLUG"}],
            [{"exit": "a", "tcp_tag": "api"}],
            [{"exit": "a", "tcp_backend_port": 70000}],
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_pinned_overrides(bad)

        missing_file = self.root / "missing.json"
        bad_file = self.root / "bad-ob.json"
        bad_file.write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Could not read"):
            resolve_pinned_exits(self._transit_cfg(transit={"outbound_files": [str(missing_file)]}), strict=True)
        with self.assertRaisesRegex(ValueError, "must define an outbound with a tag"):
            resolve_pinned_exits(self._transit_cfg(transit={"outbound_files": [str(bad_file)]}), strict=True)

        with self.assertRaisesRegex(ValueError, "Duplicate pinned exit slug"):
            self._transit_cfg(
                pinned_exits=[{"exit": "ru1-en1", "slug": "same"}, {"exit": "ru1-de1", "slug": "same"}],
            )
