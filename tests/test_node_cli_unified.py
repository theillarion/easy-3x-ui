"""Tests for F-010: unified CLI flags, interactive/non-interactive parity, remote auth, and node list."""

import json
import stat
from contextlib import nullcontext, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import MagicMock, patch

from setup3ui import cli
from setup3ui.panel import exit_sync


class UnifiedCliTests(TestCase):
    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def _panel_cfg(self, nodes: list[dict] | None = None) -> dict:
        return {
            "role": "panel",
            "https": "caddy",
            "panel_domain": "master.example.org",
            "subscription_domain": "gateway.example.org",
            "panel_port": 2053,
            "panel_nodes": nodes or [],
        }

    def test_derive_node_name_from_url_and_mint_remote_token_with_2fa(self) -> None:
        self.assertEqual(exit_sync.derive_node_name_from_url("https://master.en3.example.org:443/p/"), "en3")
        self.assertEqual(exit_sync.derive_node_name_from_url("https://node.ru2.example.org/p/"), "ru2")
        with self.assertRaisesRegex(ValueError, "Could not derive"):
            exit_sync.derive_node_name_from_url("https://--bad.example.org/p/")

        with patch.object(
            exit_sync,
            "_remote_session_request",
            side_effect=[
                ({"success": True, "obj": "csrf-before"}, MagicMock()),
                ({"success": True, "obj": True}, MagicMock()),
                ({"success": True, "obj": None}, MagicMock()),
                ({"success": True, "obj": "csrf-tok"}, MagicMock()),
                ({"success": True, "obj": {"token": "minted-node-sync-tok"}}, MagicMock()),
            ],
        ) as req:
            tok = exit_sync.mint_remote_node_token_with_login(
                "https://master.en3.example.org:443/p/",
                "admin",
                "secret",
                prompt_2fa=lambda: "654321",
            )
        self.assertEqual(tok, "minted-node-sync-tok")
        self.assertEqual(req.call_args_list[2].args[4]["twoFactorCode"], "654321")
        self.assertEqual(req.call_args_list[4].kwargs["csrf_token"], "csrf-tok")
        self.assertTrue(req.call_args_list[4].kwargs["as_json"])

        with (
            patch.object(
                exit_sync,
                "_remote_session_request",
                side_effect=[
                    ({"success": True, "obj": "csrf-before"}, MagicMock()),
                    ({"success": True, "obj": True}, MagicMock()),
                ],
            ),
            self.assertRaisesRegex(ValueError, "2FA code"),
        ):
            exit_sync.mint_remote_node_token_with_login(
                "https://master.en3.example.org:443/p/", "admin", "secret", prompt_2fa=None,
            )

    def test_resolve_remote_node_token_modes_and_save_file(self) -> None:
        tok_file = self.root / "n1.token"
        tok_file.write_text("file-tok-123\n", encoding="utf-8")
        tok_file.chmod(0o600)
        auth_file = self.root / "auth.yml"
        auth_file.write_text("admin_username: op\nadmin_password: pw\n", encoding="utf-8")

        with self.assertRaisesRegex(ValueError, "not both"):
            exit_sync.resolve_remote_node_token(
                "https://master.en3.example.org/p/",
                token_file=tok_file,
                auth_file=auth_file,
                interactive=False,
                read_token_fn=lambda p: p.read_text().strip(),
                read_yaml_fn=lambda _p: {},
            )
        self.assertEqual(
            exit_sync.resolve_remote_node_token(
                "https://master.en3.example.org/p/",
                token_file=tok_file,
                interactive=False,
                read_token_fn=lambda p: p.read_text().strip(),
                read_yaml_fn=lambda _p: {},
            ),
            ("file-tok-123", True),
        )
        with patch.object(exit_sync, "mint_remote_node_token_with_login", return_value="minted-auth"):
            self.assertEqual(
                exit_sync.resolve_remote_node_token(
                    "https://master.en3.example.org/p/",
                    auth_file=auth_file,
                    interactive=False,
                    read_token_fn=lambda p: p.read_text().strip(),
                    read_yaml_fn=lambda _p: {"admin_username": "op", "admin_password": "pw"},
                ),
                ("minted-auth", False),
            )
        with patch("getpass.getpass", side_effect=["typed-token"]):
            self.assertEqual(
                exit_sync.resolve_remote_node_token(
                    "https://master.en3.example.org/p/",
                    interactive=True,
                    read_token_fn=lambda p: p.read_text().strip(),
                    read_yaml_fn=lambda _p: {},
                ),
                ("typed-token", False),
            )
        with (
            patch("getpass.getpass", side_effect=["", "pw"]),
            patch("builtins.input", return_value="op"),
            patch.object(exit_sync, "mint_remote_node_token_with_login", return_value="minted-tty"),
        ):
            self.assertEqual(
                exit_sync.resolve_remote_node_token(
                    "https://master.en3.example.org/p/",
                    interactive=True,
                    read_token_fn=lambda p: p.read_text().strip(),
                    read_yaml_fn=lambda _p: {},
                ),
                ("minted-tty", False),
            )
        saved = exit_sync.save_node_token_file(self.root, "en3", "secret-token")
        self.assertEqual(saved, self.root / "tokens" / "en3.token")
        self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(saved.parent.stat().st_mode), 0o700)

    def test_node_add_interactive_and_non_interactive_and_node_list(self) -> None:
        install_dir = self.root / "panel"
        install_dir.mkdir()
        api = MagicMock()
        panel_nodes: list[dict] = []

        # Interactive node add with ZERO user flags (prompts URL, name default, token, defaults inbounds=['all']).
        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=True),
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=install_dir),
            patch.object(cli, "read_config", side_effect=lambda *_a, **_kw: self._panel_cfg(panel_nodes)),
            patch("setup3ui.deploy.reconfigure._login", return_value=api),
            patch.object(exit_sync, "validate_exit_url", side_effect=lambda u, **_kw: u),
            patch("builtins.input", side_effect=["https://master.en3.example.org:443/p/", ""]),
            patch("getpass.getpass", side_effect=["interactive-node-tok"]),
            patch("setup3ui.deploy.lifecycle.add_panel_node") as add_fn,
        ):
            cli.main(["node", "add", "--install-dir", str(install_dir)])
        opts = add_fn.call_args.args[3]
        self.assertEqual(opts["name"], "en3")
        self.assertEqual(opts["inbounds"], ["all"])
        self.assertEqual(opts["token_file"], str(install_dir / "tokens" / "en3.token"))
        self.assertEqual(Path(opts["token_file"]).read_text(encoding="utf-8").strip(), "interactive-node-tok")

        # Non-interactive node add with --url and --auth-file (omits --name and --inbound -> auto en3 + all).
        auth_file = self.root / "exit-auth.yml"
        auth_file.write_text("admin_username: op\nadmin_password: pw\n", encoding="utf-8")
        with (
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=install_dir),
            patch.object(cli, "read_config", side_effect=lambda *_a, **_kw: self._panel_cfg(panel_nodes)),
            patch("setup3ui.deploy.reconfigure._login", return_value=api),
            patch.object(exit_sync, "validate_exit_url", side_effect=lambda u, **_kw: u),
            patch.object(exit_sync, "mint_remote_node_token_with_login", return_value="minted-en3-tok"),
            patch("setup3ui.deploy.lifecycle.add_panel_node") as add_auto,
        ):
            cli.main([
                "node", "add", "--url", "https://master.en3.example.org:443/p/",
                "--auth-file", str(auth_file), "--install-dir", str(install_dir), "--non-interactive",
            ])
        self.assertEqual(add_auto.call_args.args[3]["name"], "en3")
        self.assertEqual(add_auto.call_args.args[3]["inbounds"], ["all"])
        self.assertEqual(Path(add_auto.call_args.args[3]["token_file"]).read_text(encoding="utf-8").strip(), "minted-en3-tok")

        # Non-interactive missing --url fails.
        with (
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=install_dir),
            patch.object(cli, "read_config", return_value=self._panel_cfg()),
            patch("setup3ui.deploy.reconfigure._login", return_value=api),
            self.assertRaises(SystemExit),
        ):
            cli.main(["node", "add", "--install-dir", str(install_dir), "--non-interactive"])

        # node list empty, text, and --json
        out = StringIO()
        with (
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=install_dir),
            patch.object(cli, "read_config", return_value=self._panel_cfg([])),
            redirect_stdout(out),
        ):
            cli.main(["node", "list", "--install-dir", str(install_dir)])
        self.assertIn("No nodes configured.", out.getvalue())

        nodes_cfg = [opts]
        out_txt, out_json = StringIO(), StringIO()
        with (
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=install_dir),
            patch.object(cli, "read_config", return_value=self._panel_cfg(nodes_cfg)),
            redirect_stdout(out_txt),
        ):
            cli.main(["node", "list", "--install-dir", str(install_dir)])
        self.assertIn("en3 | https://master.en3.example.org:443/p/ | all", out_txt.getvalue())

        with (
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=install_dir),
            patch.object(cli, "read_config", return_value=self._panel_cfg(nodes_cfg)),
            redirect_stdout(out_json),
        ):
            cli.main(["node", "list", "--json", "--install-dir", str(install_dir)])
        self.assertEqual(json.loads(out_json.getvalue())[0]["name"], "en3")

    def test_node_remove_replace_and_client_add_optional_flags(self) -> None:
        install_dir = self.root / "panel"
        install_dir.mkdir()
        nodes_cfg = [{
            "name": "en3",
            "url": "https://master.en3.example.org:443/p/",
            "token_file": str(install_dir / "tokens" / "en3.token"),
            "inbounds": ["all"],
        }]
        api = MagicMock()
        api.call.return_value = [{"id": 1, "name": "en3", "transitive": False}]

        # Interactive node remove without --name picks by number.
        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=True),
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=install_dir),
            patch.object(cli, "read_config", return_value=self._panel_cfg(nodes_cfg)),
            patch("setup3ui.deploy.reconfigure._login", return_value=api),
            patch("builtins.input", return_value="1"),
            patch("setup3ui.deploy.lifecycle.remove_panel_node") as rm_fn,
            redirect_stdout(StringIO()),
        ):
            cli.main(["node", "remove", "--yes", "--install-dir", str(install_dir)])
        self.assertEqual(rm_fn.call_args.args[3], "en3")

        # Interactive node replace without --name/--url/--token-file picks by number & keeps URL default.
        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=True),
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=install_dir),
            patch.object(cli, "read_config", return_value=self._panel_cfg(nodes_cfg)),
            patch("setup3ui.deploy.reconfigure._login", return_value=api),
            patch.object(exit_sync, "validate_exit_url", side_effect=lambda u, **_kw: u),
            patch("builtins.input", side_effect=["1", ""]),
            patch("getpass.getpass", side_effect=["replaced-tok"]),
            patch("setup3ui.deploy.lifecycle.replace_panel_node") as rep_fn,
            redirect_stdout(StringIO()),
        ):
            cli.main(["node", "replace", "--yes", "--install-dir", str(install_dir)])
        self.assertEqual(rep_fn.call_args.args[3]["name"], "en3")
        self.assertEqual(rep_fn.call_args.args[3]["inbounds"], ["all"])

        # Non-interactive node remove/replace without --name fail.
        for subcmd in ("remove", "replace"):
            with (
                patch("setup3ui.deploy.managed.operation_lock", nullcontext),
                patch("setup3ui.deploy.managed.managed_directory", return_value=install_dir),
                patch.object(cli, "read_config", return_value=self._panel_cfg(nodes_cfg)),
                patch("setup3ui.deploy.reconfigure._login", return_value=api),
                self.assertRaises(SystemExit),
            ):
                cli.main(["node", subcmd, "--yes", "--install-dir", str(install_dir), "--non-interactive"])

        # Interactive client add without --name/--inbound prompts client name and defaults to all.
        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=True),
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=install_dir),
            patch.object(cli, "read_config", return_value=self._panel_cfg()),
            patch("setup3ui.deploy.reconfigure._login", return_value=api),
            patch("builtins.input", return_value="alice"),
            patch("setup3ui.panel.clients.prepare_client") as client_fn,
        ):
            cli.main(["client", "add", "--install-dir", str(install_dir)])
        self.assertEqual(client_fn.call_args.args[2:4], ("alice", ["all"]))

        # Non-interactive client add without --name fails.
        with (
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            self.assertRaises(SystemExit),
        ):
            cli.main(["client", "add", "--install-dir", str(install_dir), "--non-interactive"])
