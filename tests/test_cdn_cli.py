"""Check CDN helper functions and setup-3x-ui cdn {add,list,remove} CLI commands."""

import json
import shutil
from contextlib import ExitStack, nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

import yaml

from setup3ui import ASSETS, cli
from setup3ui.config import validate_config
from setup3ui.panel.cdn import (
    allocate_cdn_port,
    build_added_cdn_config,
    build_removed_cdn_config,
    list_cdns,
    resolve_cdn_target,
    validate_cdn_role,
)


class CdnCliTests(TestCase):
    def setUp(self) -> None:
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        shutil.copytree(ASSETS / "roles", self.root / "roles")
        shutil.copytree(ASSETS / "presets", self.root / "presets")
        self.config_path = self.root / "config.yml"
        self.transit_cfg = validate_config({
            "role": "transit",
            "https": "caddy",
            "domain": "ru1.example.org",
            "email": "ops@example.org",
            "install_dir": str(self.root),
            "transit": {"allow_pending_exits": True},
        })
        self.config_path.write_text(yaml.safe_dump(self.transit_cfg), encoding="utf-8")
        self.stdout = StringIO()
        self.stderr = StringIO()
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(redirect_stdout(self.stdout))
        stack.enter_context(redirect_stderr(self.stderr))
        stack.enter_context(patch("setup3ui.deploy.managed.managed_directory", return_value=self.root))
        stack.enter_context(patch("setup3ui.deploy.managed.operation_lock", nullcontext))

    def test_helpers_validate_allocate_list_and_resolve(self) -> None:
        validate_cdn_role(self.transit_cfg)
        self.assertEqual(allocate_cdn_port(self.transit_cfg), 8080)

        with self.assertRaisesRegex(ValueError, "panel role does not support CDN"):
            validate_cdn_role({"role": "panel", "https": "caddy"})
        with self.assertRaisesRegex(ValueError, "requires https: caddy"):
            validate_cdn_role({"role": "exit", "https": "certbot"})
        with self.assertRaisesRegex(ValueError, "No CDN backends"):
            resolve_cdn_target(self.transit_cfg, edge="edge.example.org")

        two_cdns = validate_config(
            dict(self.transit_cfg)
            | {
                "cdn": [
                    {"provider": "selectel", "edge": "edge.example.org", "path": "/media/hls/a1/index.m3u8"},
                    {"provider": "yandex", "edge": "edge.example.org", "path": "/media/hls/b2/index.m3u8"},
                ]
            }
        )
        self.assertEqual(allocate_cdn_port(two_cdns), 8082)
        items = list_cdns(two_cdns)
        self.assertEqual([item["remark"] for item in items], ["🇪🇺 AUTO 📱 MOBILE (Selectel)", "🇪🇺 AUTO 📱 MOBILE (Yandex)"])

        with self.assertRaisesRegex(ValueError, "Specify --edge or --port"):
            resolve_cdn_target(two_cdns)
        with self.assertRaisesRegex(ValueError, "Multiple CDN backends"):
            resolve_cdn_target(two_cdns, edge="EDGE.EXAMPLE.ORG")
        with self.assertRaisesRegex(ValueError, "not found"):
            resolve_cdn_target(two_cdns, edge="missing.example.org")
        self.assertEqual(resolve_cdn_target(two_cdns, edge="edge.example.org", port=8081)["provider"], "yandex")

        added_cfg = build_added_cdn_config(
            self.transit_cfg,
            provider="timeweb",
            edge="tw.example.org",
            origin="node.ru1.example.org",
            path="/media/hls/aa11/index.m3u8",
            port=8080,
            remark="Custom TW",
        )
        self.assertEqual(added_cfg["cdn"][0]["remark"], "Custom TW")
        removed_cfg = build_removed_cdn_config(added_cfg, 8080)
        self.assertEqual(removed_cfg["cdn"], [])

        # Interactive invalid provider and out-of-range port fail clearly.
        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", return_value="cloudflare"),
            self.assertRaises(SystemExit),
        ):
            cli.main(["cdn", "add", "--install-dir", str(self.root)])
        self.assertIn("Choose selectel, yandex, timeweb, vk or beget.", self.stderr.getvalue())

        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=["selectel", "s.example.org", "", "/media/x", "70000"]),
            self.assertRaises(SystemExit),
        ):
            cli.main(["cdn", "add", "--install-dir", str(self.root)])
        self.assertIn("CDN port must be a port between 1 and 65535.", self.stderr.getvalue())

    def test_cli_cdn_list_empty_text_and_json(self) -> None:
        cli.main(["cdn", "list", "--install-dir", str(self.root)])
        self.assertIn("No CDN backends configured.", self.stdout.getvalue())

        self.stdout.seek(0)
        self.stdout.truncate(0)
        with_cdn = validate_config(
            dict(self.transit_cfg)
            | {
                "cdn": [
                    {"provider": "timeweb", "edge": "tw.example.org", "path": "/media/hls/a1/index.m3u8"},
                ]
            }
        )
        self.config_path.write_text(yaml.safe_dump(with_cdn), encoding="utf-8")
        cli.main(["cdn", "list", "--install-dir", str(self.root)])
        self.assertIn("timeweb | tw.example.org -> node.ru1.example.org:8080/media/hls/a1/index.m3u8 | 🇪🇺 AUTO 📱 MOBILE (Timeweb)", self.stdout.getvalue())

        self.stdout.seek(0)
        self.stdout.truncate(0)
        cli.main(["cdn", "list", "--install-dir", str(self.root), "--json"])
        parsed = json.loads(self.stdout.getvalue())
        self.assertEqual(parsed[0]["provider"], "timeweb")
        self.assertEqual(parsed[0]["tag"], "in-8080-xhttp-cdn-timeweb")

    def test_cli_add_beget(self) -> None:
        with patch("setup3ui.deploy.reconfigure.apply_config") as apply_fn:
            cli.main([
                "cdn", "add", "--provider", "beget", "--edge", "edge-beget.msk.example.com",
                "--origin", "node.msk.example.com", "--path", "/media/hls/7f42a9c1/segment0.ts",
                "--non-interactive", "--install-dir", str(self.root),
            ])
        backend, = apply_fn.call_args.args[2]["cdn"]
        self.assertEqual(backend["provider"], "beget")
        self.assertEqual(backend["path"], "/media/hls/7f42a9c1/segment0.ts")

    def test_cli_cdn_add_non_interactive_and_interactive(self) -> None:
        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=False),
            patch("setup3ui.deploy.reconfigure.apply_config") as apply_fn,
            patch("setup3ui.config.secrets.token_hex", return_value="deadbeef"),
        ):
            cli.main([
                "cdn", "add", "--provider", "vk", "--edge", "vk-edge.example.org",
                "--non-interactive", "--force-role-conflicts", "--install-dir", str(self.root),
            ])
        applied = apply_fn.call_args.args[2]
        self.assertEqual(applied["cdn"], [{
            "provider": "vk",
            "edge": "vk-edge.example.org",
            "origin": "node.ru1.example.org",
            "port": 8080,
            "path": "/media/hls/deadbeef/index.m3u8",
        }])
        self.assertFalse(apply_fn.call_args.kwargs["interactive"])
        self.assertTrue(apply_fn.call_args.kwargs["force_role_conflicts"])

        # Missing --provider / --edge non-interactively fails cleanly.
        with patch("setup3ui.cli.sys.stdin.isatty", return_value=False), self.assertRaises(SystemExit):
            cli.main(["cdn", "add", "--edge", "tw.example.org", "--non-interactive", "--install-dir", str(self.root)])
        self.assertIn("Specify --provider", self.stderr.getvalue())

        with patch("setup3ui.cli.sys.stdin.isatty", return_value=False), self.assertRaises(SystemExit):
            cli.main(["cdn", "add", "--provider", "selectel", "--non-interactive", "--install-dir", str(self.root)])
        self.assertIn("Specify --edge", self.stderr.getvalue())

        # Interactive mode prompts for missing values and accepts defaults.
        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=["selectel", "sel.example.org", "", "/media/custom", ""]),
            patch("setup3ui.deploy.reconfigure.apply_config") as apply_tty,
        ):
            cli.main(["cdn", "add", "--remark", "My Selectel", "--install-dir", str(self.root)])
        self.assertEqual(apply_tty.call_args.args[2]["cdn"][0], {
            "provider": "selectel",
            "edge": "sel.example.org",
            "origin": "node.ru1.example.org",
            "port": 8080,
            "path": "/media/custom",
            "remark": "My Selectel",
        })
        self.assertTrue(apply_tty.call_args.kwargs["interactive"])

    def test_cli_cdn_remove_interactive_cancel_confirm_and_non_interactive(self) -> None:
        with_cdn = validate_config(
            dict(self.transit_cfg)
            | {
                "cdn": [
                    {"provider": "selectel", "edge": "sel.example.org", "path": "/media/hls/a1/index.m3u8"},
                    {"provider": "yandex", "edge": "ya.example.org", "path": "/media/hls/b2/index.m3u8"},
                ]
            }
        )
        self.config_path.write_text(yaml.safe_dump(with_cdn), encoding="utf-8")

        # Cancel in interactive mode does not call apply_config.
        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=["2", "n"]),
            patch("setup3ui.deploy.reconfigure.apply_config") as apply_cancel,
        ):
            cli.main(["cdn", "remove", "--install-dir", str(self.root)])
        apply_cancel.assert_not_called()
        self.assertIn("CDN removal cancelled.", self.stdout.getvalue())

        # Non-interactive without --yes fails.
        with patch("setup3ui.cli.sys.stdin.isatty", return_value=False), self.assertRaises(SystemExit):
            cli.main(["cdn", "remove", "--edge", "ya.example.org", "--non-interactive", "--install-dir", str(self.root)])
        self.assertIn("Use --yes to confirm", self.stderr.getvalue())

        # Non-interactive with --edge and --yes removes only matching entry and sets allow_remove_cdn=True.
        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=False),
            patch("setup3ui.deploy.reconfigure.apply_config") as apply_rm,
        ):
            cli.main(["cdn", "remove", "--edge", "ya.example.org", "--yes", "--non-interactive", "--install-dir", str(self.root)])
        self.assertTrue(apply_rm.call_args.kwargs["allow_remove_cdn"])
        self.assertEqual([item["edge"] for item in apply_rm.call_args.args[2]["cdn"]], ["sel.example.org"])

        # Rejects panel role cleanly.
        panel_cfg = validate_config({"role": "panel", "domain": "p.example.org", "email": "ops@example.org"})
        self.config_path.write_text(yaml.safe_dump(panel_cfg), encoding="utf-8")
        with self.assertRaises(SystemExit):
            cli.main(["cdn", "list", "--install-dir", str(self.root)])
        self.assertIn("panel role does not support CDN", self.stderr.getvalue())

    def test_node_sync_auto_hosts_skips_cdn_security_none_inbounds(self) -> None:
        from setup3ui.panel.managed_inbounds import discover_node_host_endpoints

        endpoints = discover_node_host_endpoints(
            {"name": "RU1", "url": "https://master.ru1.example.org/p/", "token_file": "/root/ru1.token", "inbounds": ["all"]},
            remote_inbounds=[
                {
                    "id": 1, "port": 8444, "tag": "in-8444-tcp", "protocol": "vless", "listen": "127.0.0.1",
                    "streamSettings": {"network": "tcp", "security": "reality", "externalProxy": [{"dest": "ru1.example.org"}]},
                },
                {
                    "id": 2, "port": 8080, "tag": "in-8080-xhttp-cdn-timeweb", "protocol": "vless", "listen": "127.0.0.1",
                    "streamSettings": {"network": "xhttp", "security": "none", "externalProxy": [{"dest": "tw.example.org"}]},
                },
            ],
        )
        self.assertEqual(endpoints, [("tcp", 8444, "ru1.example.org", 443, None)])
