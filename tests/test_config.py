"""Check the YAML contract and the generated parts of the config."""

from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import ClassVar
from unittest import TestCase
from unittest.mock import patch

from setup3ui.config import (
    XHTTP_EXAMPLE,
    port_plan,
    read_config,
    use_saved_paths,
    validate_config,
)


class ConfigTests(TestCase):
    base: ClassVar[dict[str, str]] = {
        "domain": "EXAMPLE.ORG",
        "email": "test@example.org",
    }
    edge: ClassVar[dict[str, str]] = {"provider": "yandex", "edge": "edge.example.org"}

    def test_defaults_and_caddy_ports(self) -> None:
        standalone = validate_config(
            self.base | {"direct_xhttp": True, "reality": True}
        )
        self.assertEqual(standalone["panel_domain"], "master.example.org")
        self.assertEqual(standalone["subscription_domain"], "gateway.example.org")
        self.assertEqual(standalone["direct_xhttp_path"], "/")
        self.assertEqual(port_plan(standalone)["TCP REALITY"], 443)
        self.assertNotIn("Caddy HTTPS", port_plan(standalone))

        caddy = validate_config(
            self.base | {"https": "caddy", "reality": True, "cdn": [self.edge]}
        )
        self.assertEqual(caddy["reality_address"], "example.org")
        self.assertEqual(
            caddy["cdn"],
            [
                self.edge
                | {"origin": "node.example.org", "port": 8080, "path": XHTTP_EXAMPLE}
            ],
        )
        self.assertEqual(port_plan(caddy)["TCP REALITY"], 8444)
        self.assertEqual(port_plan(caddy)["Caddy HTTPS"], 443)

        multi_cdn = validate_config(
            self.base
            | {
                "https": "caddy",
                "cdn": [
                    {"provider": "selectel", "edge": "s.example.org", "port": 8081},
                    {"provider": "timeweb", "edge": "t.example.org", "path": "/media/hls/aa11/index.m3u8"},
                    {"provider": "yandex", "edge": "y.example.org", "path": "/media/hls/bb22/index.m3u8"},
                    {"provider": "vk", "edge": "vk-edge.example.org", "path": "generate"},
                    {"provider": "beget", "edge": "b.example.org", "path": "generate"},
                ],
                "inbound_templates": {"vk": "/etc/setup-3x-ui/templates/vk.json"},
            }
        )
        self.assertEqual([item["port"] for item in multi_cdn["cdn"]], [8081, 8080, 8082, 8083, 8084])
        self.assertEqual([item["provider"] for item in multi_cdn["cdn"]], ["selectel", "timeweb", "yandex", "vk", "beget"])

    def test_invalid_config(self) -> None:
        cases = (
            ({"https": "letsencrypt"}, "https must"),
            ({"install_dir": 42}, "absolute path"),
            ({"install_dir": "./3x-ui"}, "absolute path"),
            ({"docker_user": "root"}, "regular Linux user"),
            ({"docker_user": "2test"}, "regular Linux user"),
            ({"admin_username": []}, "non-empty string"),
            ({"reality_tag": " "}, "non-empty string"),
            ({"direct_xhttp_tag": "abc\ndef"}, "non-empty string"),
            ({"reality": 1}, "true or false"),
            ({"domain": "https://example.org"}, "domain name"),
            ({"subscription_domain": "master.example.org"}, "must be different"),
            ({"email": "invalid"}, "valid ACME contact"),
            ({"cdn": {}}, "cdn must be a list"),
            ({"cdn": [self.edge]}, "require Caddy"),
            ({"reality_sni": "example.org"}, "non-empty list"),
            ({"reality_sni": []}, "non-empty list"),
            ({"reality_sni": [None]}, "domain name"),
            (
                {
                    "https": "caddy",
                    "reality": True,
                    "reality_sni": ["gateway.example.org"],
                },
                "site names",
            ),
            ({"direct_xhttp_path": "/media?foo=bar"}, "absolute URL path"),
            ({"direct_xhttp_path": "/media/../foo"}, "absolute URL path"),
            ({"direct_xhttp_path": 1}, "absolute URL path"),
            ({"reality_target": 443}, "domain and port"),
            ({"reality_target": "example.org"}, "domain and port"),
            ({"reality_target": "example.org:https"}, "valid port"),
            ({"reality_target": "example.org:65536"}, "valid port"),
            ({"action": "update"}, "YAML action"),
            ({"confirm": "yes"}, "confirm must"),
            ({"backup_file": 12}, "backup_file must"),
            ({"backup_file": "db/x-ui.db"}, "backup_file must"),
            ({"action": "reset", "backup_file": "/tmp/x-ui.db"}, "Use restore instead"),
            ({"panel_port": 65536}, "requires a port"),
            ({"panel_port": True}, "requires a port"),
            ({"panel_port": 2096}, "assigned to Panel and Subscriptions"),
        )
        for changes, error in cases:
            with (
                self.subTest(changes=changes),
                self.assertRaisesRegex(ValueError, error),
            ):
                validate_config(self.base | changes)
        with self.assertRaisesRegex(ValueError, "must be a mapping"):
            validate_config(None)

    def test_invalid_cdn(self) -> None:
        cases = (
            (["yandex"], "must be a mapping"),
            ([self.edge | {"provider": "unknown"}], "provider must"),
            ([self.edge | {"remark": 21}], "non-empty string"),
            ([self.edge | {"tag": " "}], "non-empty string"),
            ([self.edge | {"origin": "master.example.org"}], "must differ"),
            ([self.edge | {"path": "/"}], "absolute URL path"),
            ([self.edge | {"path": 1}], "absolute URL path"),
            ([self.edge, self.edge], "overlaps"),
            (
                [self.edge | {"path": "/media"}, self.edge | {"path": "/media/clip"}],
                "overlaps",
            ),
            (
                [self.edge | {"path": "/media/clip"}, self.edge | {"path": "/media"}],
                "overlaps",
            ),
        )
        for backends, error in cases:
            with (
                self.subTest(backends=backends),
                self.assertRaisesRegex(ValueError, error),
            ):
                validate_config(self.base | {"https": "caddy", "cdn": backends})

    def test_force_only_drops_unknown_fields(self) -> None:
        stderr = StringIO()
        raw = self.base | {
            "https": "caddy",
            "old": False,
            "cdn": [self.edge | {"old": True}],
        }
        with self.assertRaisesRegex(ValueError, "Unknown config fields"):
            validate_config(raw)
        with redirect_stderr(stderr):
            clean = validate_config(raw, force=True)
        self.assertIn("Ignoring unknown config fields: old.", stderr.getvalue())
        self.assertIn("Ignoring unknown cdn[0] fields: old.", stderr.getvalue())
        self.assertNotIn("old", clean)
        self.assertNotIn("old", clean["cdn"][0])
        with redirect_stderr(stderr), self.assertRaisesRegex(ValueError, "valid ACME"):
            validate_config(raw | {"email": "invalid"}, force=True)

    def test_reapply_generated_paths(self) -> None:
        raw = self.base | {
            "https": "caddy",
            "direct_xhttp": True,
            "direct_xhttp_path": "generate",
            "cdn": [self.edge | {"path": "generate"}],
            "reality_sni": ["WWW.Cloudflare.com", "www.cloudflare.com"],
            "reality_target": "WWW.Cloudflare.com:443",
        }
        with patch(
            "setup3ui.config.secrets.token_hex",
            side_effect=["12345678", "aaaaaaaa", "87654321", "bbbbbbbb"],
        ):
            old = validate_config(raw)
            new = validate_config(raw)
        self.assertNotEqual(old["direct_xhttp_path"], new["direct_xhttp_path"])
        self.assertNotEqual(old["cdn"][0]["path"], new["cdn"][0]["path"])
        use_saved_paths(None, old, new)
        use_saved_paths(raw, old, new)
        self.assertEqual(old, new)
        self.assertEqual(old["reality_sni"], ["www.cloudflare.com"])
        self.assertEqual(old["reality_target"], "www.cloudflare.com:443")

    def test_read_yaml_file(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "config.yml"
            cases = (
                (
                    "domain: example.org\ndomain: example.net\n",
                    "Duplicate field 'domain' at line 2",
                ),
                ("true: example.org\n", "Expected a field name at line 1"),
                ("domain: [example.org", "Invalid YAML at line"),
            )
            for content, error in cases:
                with self.subTest(content=content):
                    path.write_text(content, encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, error):
                        read_config(path, False)

            path.write_text(
                "domain: example.org\nemail: test@example.org\naction: restore\n"
                "backup_file: /tmp/x-ui.db\nconfirm: true\n",
                encoding="utf-8",
            )
            config = read_config(path, False)
            self.assertEqual(config["panel_domain"], "master.example.org")
            for key in ("action", "backup_file", "confirm"):
                self.assertNotIn(key, config)

    def test_transit_reality_sni_mode_and_ports(self) -> None:
        transit_base = self.base | {"role": "transit", "transit": {"allow_pending_exits": True}}
        local_cfg = validate_config(transit_base)
        self.assertEqual(local_cfg["reality_sni_mode"], "local")
        self.assertEqual(local_cfg["reality_local_target_port"], 9443)
        self.assertNotIn("reality_sni", local_cfg)
        self.assertNotIn("reality_target", local_cfg)
        self.assertEqual(port_plan(local_cfg)["REALITY local target"], 9443)
        self.assertEqual(validate_config(local_cfg), local_cfg)

        custom_port = validate_config(transit_base | {"reality_local_target_port": 9445})
        self.assertEqual(custom_port["reality_sni_mode"], "local")
        self.assertEqual(port_plan(custom_port)["REALITY local target"], 9445)

        legacy = validate_config(transit_base | {"reality_sni": ["www.microsoft.com"]})
        self.assertEqual(legacy["reality_sni_mode"], "external")
        self.assertNotIn("reality_local_target_port", legacy)

        restoring = validate_config(transit_base, restoring=True)
        self.assertEqual(restoring["reality_sni_mode"], "external")
        self.assertNotIn("reality_local_target_port", restoring)

        cases = (
            ({"reality_sni_mode": "invalid"}, "local or external"),
            ({"role": "exit", "reality_sni_mode": "local"}, "requires role: transit"),
            ({"role": "transit", "https": "certbot", "reality_sni_mode": "local", "transit": {"allow_pending_exits": True}}, "requires role: transit"),
            ({"role": "transit", "reality": False, "reality_sni_mode": "local", "transit": {"allow_pending_exits": True}}, "requires role: transit"),
            ({"role": "transit", "panel_domain": "p.example.org", "subscription_domain": "s.example.org", "email": "t@example.org", "reality_sni_mode": "local", "transit": {"allow_pending_exits": True}}, "requires domain"),
            (transit_base | {"reality_sni_mode": "local", "reality_sni": ["www.microsoft.com"]}, "Remove reality_sni"),
            (transit_base | {"reality_sni_mode": "local", "reality_target": "www.microsoft.com:443"}, "Remove reality_sni"),
            (transit_base | {"reality_sni_mode": "external", "reality_local_target_port": 9443}, "requires reality_sni_mode: local"),
            (transit_base | {"reality_sni_mode": "external", "reality_sni": ["example.org"]}, "site names"),
            (transit_base | {"panel_domain": "example.org"}, "domain must differ"),
            (transit_base | {"cdn": [{"provider": "yandex", "edge": "e.example.org", "origin": "example.org"}]}, "domain must differ"),
            (transit_base | {"reality_local_target_port": 8444}, "assigned to TCP REALITY and REALITY local target"),
            ({"domain": "example.org", "email": "t@example.org", "reality_local_target_port": 9443}, "requires reality_sni_mode: local"),
        )
        for raw, error in cases:
            payload = raw if "email" in raw else (self.base | raw)
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, error):
                validate_config(payload)

    def test_role_warp_pinned_and_panel_validation_branches(self) -> None:
        from setup3ui.config import _exit_client, _exit_node_slug

        self.assertEqual(_exit_node_slug({"domain": "---"}), "exit")
        self.assertEqual(_exit_node_slug({}), "exit")
        with self.assertRaisesRegex(ValueError, "must be a mapping or false"):
            _exit_client("bad", False)
        with self.assertRaisesRegex(ValueError, "must be all or a list of tags"):
            _exit_client({"name": "c1", "inbounds": 123, "export_inbound": "auto", "export_outbound": "auto"}, False)
        with self.assertRaisesRegex(ValueError, "must be auto or an inbound tag"):
            _exit_client({"name": "c1", "inbounds": ["all"], "export_inbound": "", "export_outbound": "auto"}, False)

        transit_base = self.base | {"role": "transit", "transit": {"allow_pending_exits": True}}
        panel_base = self.base | {"role": "panel"}
        cases = (
            (self.base | {"role": "exit", "warp": "yes"}, "warp must be true or false"),
            (self.base | {"role": "exit", "warp": False, "warp_exit_client": {"name": "w"}}, "warp_exit_client requires warp: true"),
            (self.base | {"role": "transit", "transit": {"allow_pending_exits": True, "warp_outbound_files": "bad"}}, "warp_outbound_files must be a list"),
            (transit_base | {"warp_inbound": "yes"}, "warp_inbound must be true or false"),
            (
                {
                    "role": "transit",
                    "panel_domain": "p.example.org",
                    "subscription_domain": "s.example.org",
                    "reality_address": "198.51.100.1",
                    "reality_sni": ["www.microsoft.com"],
                    "reality_target": "www.microsoft.com:443",
                    "email": "ops@example.org",
                    "transit": {"allow_pending_exits": True},
                    "warp_inbound": True,
                },
                "warp_inbound requires domain or warp_domain",
            ),
            (
                transit_base | {"pinned_exits_enabled": True, "direct_xhttp": False, "direct_xhttp_backend_port": 18443},
                "direct_xhttp_backend_port requires transit with Caddy",
            ),
            (transit_base | {"pinned_exits_enabled": False, "direct_xhttp_backend_port": 18443}, "requires pinned_exits_enabled: true"),
            (transit_base | {"pinned_exits_enabled": False, "pinned_exits": []}, "requires pinned_exits_enabled: true"),
            (panel_base | {"panel_nodes": ["bad"]}, r"panel_nodes\[0\] must be a mapping"),
            (self.base | {"role": "exit", "subscription_hosts": []}, "requires the panel role"),
            (panel_base | {"subscription_hosts": ["bad"]}, r"subscription_hosts\[0\] must be a mapping"),
            (panel_base | {"subscription_hosts": [{"node": "", "address": "a.example.org"}]}, "unique, non-empty node name"),
            (panel_base | {"subscription_hosts": [{"node": "ru1", "address": "a.example.org", "tcp_port": 0}]}, "tcp_port must be a port"),
            (panel_base | {"subscription_hosts": [{"node": "ru1", "address": "a.example.org", "xhttp_inbound_port": 70000}]}, "xhttp_inbound_port must be a port"),
            (panel_base | {"subscription_hosts": [{"node": "ru1", "address": "a.example.org", "warp_inbound_port": 0}]}, "warp_inbound_port must be a port"),
            (panel_base | {"subscription_hosts": [{"node": "ru1", "address": "a.example.org", "warp_port": 443}]}, "requires .*warp_inbound_port"),
            (panel_base | {"subscription_hosts": [{"node": "ru1", "address": "a.example.org", "pinned_tcp_inbound_ports": [8450, 8450]}]}, "list of unique ports"),
        )
        for payload, error in cases:
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                validate_config(payload)
