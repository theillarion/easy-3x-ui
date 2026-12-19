"""Check command dispatch while isolating host and deployment side effects."""

import json
import sqlite3
import shutil
from contextlib import (
    ExitStack,
    closing,
    nullcontext,
    redirect_stderr,
    redirect_stdout,
)
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from setup3ui import ASSETS, cli
from setup3ui.cli import main


class CliDispatchTests(TestCase):
    def setUp(self) -> None:
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.config = self.directory / "config.yml"
        self.config.write_text(
            "domain: example.org\nemail: fixture@example.org\n", encoding="utf-8"
        )
        self.stdout = StringIO()
        self.stderr = StringIO()
        stack = ExitStack()
        self.addCleanup(stack.close)
        for context in (
            redirect_stdout(self.stdout),
            redirect_stderr(self.stderr),
            patch("setup3ui.cli.sys.stdin.isatty", return_value=False),
            patch(
                "setup3ui.deploy.managed.managed_directory", return_value=self.directory
            ),
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
        ):
            stack.enter_context(context)

    def run_command(self, *args: str) -> None:
        main([*args, "--install-dir", str(self.directory)])

    def test_validate_and_render_caddy(self) -> None:
        with self.config.open("a", encoding="utf-8") as file:
            file.write("https: caddy\nreality: true\n")
        self.run_command("validate", "--config", str(self.config))
        self.assertEqual(
            json.loads(self.stdout.getvalue())["ports"]["TCP REALITY"], 8444
        )
        self.stdout.seek(0)
        self.stdout.truncate(0)
        self.run_command("render-caddy", "--config", str(self.config))
        self.assertIn("proxy tcp/127.0.0.1:8444", self.stdout.getvalue())
        self.assertIn("reverse_proxy 127.0.0.1:2053", self.stdout.getvalue())

    def test_reality_sni_requires_terminal_and_confirmation(self) -> None:
        with self.assertRaises(SystemExit):
            self.run_command("reality-sni")
        self.assertIn("Run reality-sni in a terminal", self.stderr.getvalue())
        self.config.write_text(
            "domain: example.org\nemail: fixture@example.org\nreality: true\n",
            encoding="utf-8",
        )
        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=True),
            patch("setup3ui.interactive.ask_reality_sni", return_value={
                "reality_sni": ["tls.example.org"], "reality_target": "tls.example.org:443",
            }),
            patch("setup3ui.deploy.reconfigure.apply_config") as apply,
            patch("builtins.input", side_effect=["n", "yes"]),
        ):
            self.run_command("reality-sni")
            apply.assert_not_called()
            self.run_command("reality-sni")
        self.assertEqual(apply.call_args.args[2]["reality_sni"], ["tls.example.org"])
        self.assertIn("Current REALITY SNI", self.stdout.getvalue())
        self.assertIn("Proposed REALITY SNI", self.stdout.getvalue())

    def test_render_caddy_rejects_unresolved_auto_sni(self) -> None:
        with self.config.open("a", encoding="utf-8") as file:
            file.write("https: caddy\nreality: true\nreality_sni_auto: true\nreality_sni: [tls.example.org]\n")
        with patch("setup3ui.host.reality.scan") as scan:
            self.run_command("validate", "--config", str(self.config))
            with self.assertRaises(SystemExit):
                self.run_command("render-caddy", "--config", str(self.config))
        scan.assert_not_called()
        self.assertIn("resolved REALITY SNI", self.stderr.getvalue())

    def test_missing_transit_exits_precedes_yaml_sni_and_deployment(self) -> None:
        directory = self.directory / "new"
        self.config.write_text(
            f"role: transit\ninstall_dir: {directory}\ndomain: example.org\nemail: fixture@example.org\n"
            "reality_sni_auto: true\nreality_sni: [sni.example.net]\n",
            encoding="utf-8",
        )
        with (
            patch("setup3ui.host.reality.resolve_sni") as resolve,
            patch("setup3ui.deploy.managed.operation_lock") as lock,
            patch("setup3ui.deploy.install.install") as install,
            self.assertRaises(SystemExit) as failure,
        ):
            self.run_command("install", "--config", str(self.config))
        self.assertEqual(failure.exception.code, 1)
        self.assertIn("Transit requires outbound files", self.stderr.getvalue())
        resolve.assert_not_called()
        lock.assert_not_called()
        install.assert_not_called()
        self.assertFalse(directory.exists())

    def test_install_from_transit_backup_does_not_require_activation_inputs(self) -> None:
        directory = self.directory / "new"
        source = self.directory / "backup.db"
        self.config.write_text(
            f"role: transit\ninstall_dir: {directory}\ndomain: example.org\nemail: fixture@example.org\n",
            encoding="utf-8",
        )
        with (
            patch("setup3ui.cli.backup_defaults", return_value={}),
            patch("setup3ui.deploy.install.install") as install,
            patch("setup3ui.cli._check_role_files") as check_files,
        ):
            self.run_command("install", "--from", str(source), "--config", str(self.config))
        check_files.assert_not_called()
        self.assertEqual(install.call_args.kwargs["source"], source)
        self.assertEqual(install.call_args.args[0]["transit"]["outbound_files"], [])

    def test_no_confirmation_leaves_data_and_token_alone(self) -> None:
        selectors = (
            (
                ["reset"],
                "setup3ui.deploy.lifecycle.reset",
                "Database reset was not confirmed.",
            ),
            (
                ["uninstall", "--purge-data"],
                "setup3ui.deploy.lifecycle.uninstall",
                "Data removal was not confirmed.",
            ),
            (
                ["update", "--rotate-token"],
                "setup3ui.deploy.lifecycle.update",
                "Token replacement was not confirmed.",
            ),
            (
                ["update", "--rotate-token", "--yes", "--token-name", "invalid name"],
                "setup3ui.deploy.lifecycle.update",
                "Invalid token name.",
            ),
        )
        for args, target, message in selectors:
            with (
                self.subTest(args=args),
                patch(target) as operation,
                self.assertRaises(SystemExit) as error,
            ):
                self.run_command(*args)
            self.assertEqual(error.exception.code, 1)
            self.assertIn(message, self.stderr.getvalue())
            operation.assert_not_called()

    def test_confirmed_reset_uses_auth_yaml(self) -> None:
        job = self.directory / "reset.yml"
        job.write_text(
            f"action: reset\ninstall_dir: {self.directory}\nconfirm: true\n"
            "admin_username: tester\nadmin_password: fixture-pass\n",
            encoding="utf-8",
        )
        with patch("setup3ui.deploy.lifecycle.reset") as reset:
            main(["--config", str(job), "--non-interactive"])
        directory, config, auth = reset.call_args.args
        self.assertEqual(directory, self.directory)
        self.assertEqual(config["https"], "certbot")
        self.assertEqual(auth["admin_username"], "tester")
        self.assertEqual(reset.call_args.kwargs, {"interactive": False})

    def test_update_rotates_token_only_when_requested(self) -> None:
        with (
            patch("setup3ui.deploy.lifecycle.update") as update,
            patch("setup3ui.deploy.lifecycle.rotate_token") as rotate,
        ):
            self.run_command("update", "--component", "panel")
            rotate.assert_not_called()
            self.run_command(
                "update", "--rotate-token", "--yes", "--token-name", "fixture-token"
            )
        self.assertEqual(update.call_args_list[0].args[2], "panel")
        self.assertEqual(rotate.call_args.args[2], "fixture-token")
        self.assertIn("invalidates the previous token", self.stdout.getvalue())

    def test_diagnostics_does_not_require_readable_saved_config(self) -> None:
        with (
            patch(
                "setup3ui.cli.read_config", side_effect=PermissionError("test error")
            ),
            patch("setup3ui.diagnostics.connections.test_connections") as test,
        ):
            self.run_command(
                "test",
                "--resource",
                "https://example.org/",
                "--json",
                "--download-xray",
            )
            test.assert_called_once_with(
                None, None, ["https://example.org/"], "xray", True, download=True, non_interactive=False
            )
            with self.assertRaises(SystemExit) as error:
                self.run_command("test", "--config", str(self.config))
        self.assertEqual(error.exception.code, 1)
        self.assertIn("test error", self.stderr.getvalue())

    def test_restore_interactive_uses_sorted_snapshots_and_destructive_confirmation(self) -> None:
        backups = self.directory / "backups"
        snapshot = backups / "2026-11-29" / "x-ui.db"
        snapshot.parent.mkdir(parents=True)
        snapshot.touch()
        legacy = backups / "x-ui-2026-11-27.db"
        legacy.touch()
        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=["3", "1", "n", "2", "yes"]),
            patch("setup3ui.panel.restore.restore_panel", return_value=snapshot.parent) as restore,
        ):
            with self.assertRaises(SystemExit):
                self.run_command("restore")
            self.assertIn("Choose a backup number", self.stderr.getvalue())
            self.run_command("restore")
            restore.assert_not_called()
            self.assertIn("Restore cancelled.", self.stdout.getvalue())
            self.run_command("restore")
        self.assertEqual(restore.call_args.args[::2], (self.directory, legacy))
        self.assertIn(f"1. {snapshot}", self.stdout.getvalue())
        self.assertIn(f"2. {legacy}", self.stdout.getvalue())

    def test_backup_defaults_use_db_for_endpoints_and_omit_credentials(self) -> None:
        bundled = self.directory / "backup"
        bundled.mkdir()
        db_path = bundled / "x-ui.db"
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("CREATE TABLE settings (key TEXT, value TEXT)")
            db.executemany("INSERT INTO settings VALUES (?, ?)", [
                ("webListen", "127.0.0.1"), ("webDomain", "master.backup.example.org"),
                ("webPort", "5999"), ("subDomain", "bad domain"), ("subPort", "65536"),
            ])
        self.assertEqual(cli.backup_defaults(db_path), {
            "https": "caddy", "panel_domain": "master.backup.example.org", "panel_port": 5999,
        })
        (bundled / "config.yml").write_text(
            f"domain: backup.example.org\nemail: ops@example.org\ninstall_dir: {bundled}\n"
            "https: certbot\nadmin_username: fixture\nadmin_password: fixture-password\ndocker_user: runner\n",
        )
        config = cli.backup_defaults(bundled)
        self.assertEqual(config["https"], "certbot")
        self.assertEqual(config["panel_domain"], "master.backup.example.org")
        self.assertEqual(config["subscription_port"], 2096)
        self.assertFalse({"install_dir", "admin_username", "admin_password", "docker_user"} & config.keys())

    def test_restore_yaml_rejects_relative_install_dir_and_sni_before_mutation(self) -> None:
        for extra, error in (
            ("install_dir: relative\n", "install_dir must be an absolute path."),
            ("reality_sni_auto: true\n", "Run REALITY SNI selection separately"),
        ):
            job = self.directory / "restore.yml"
            job.write_text("action: restore\nconfirm: true\n" + extra)
            with self.subTest(extra=extra), patch("setup3ui.cli.restore") as restore, self.assertRaises(SystemExit):
                main(["--config", str(job)])
            self.assertIn(error, self.stderr.getvalue())
            restore.assert_not_called()

    def test_live_render_reuses_saved_transit_tag_and_includes_gui_inbounds(self) -> None:
        for name in ("roles", "presets"):
            shutil.copytree(ASSETS / name, self.directory / name)
        base_config = (
            f"role: transit\ninstall_dir: {self.directory}\ndomain: example.org\nemail: fixture@example.org\n"
            "direct_xhttp: false\ntransit: {allow_pending_exits: true}\n"
        )
        self.config.write_text(base_config + "reality_tag: existing-custom\n")
        incoming = self.directory / "incoming.yml"
        incoming.write_text(base_config)
        db_path = self.directory / "db" / "x-ui.db"
        db_path.parent.mkdir()
        sniffing = json.dumps({"enabled": True, "destOverride": ["http", "tls", "quic"]})
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("CREATE TABLE settings (key TEXT, value TEXT)")
            template = json.loads((ASSETS / "xray-default.json").read_text())
            template["routing"]["domainStrategy"] = "IPOnDemand"
            db.execute("INSERT INTO settings VALUES (?, ?)", ("xrayTemplateConfig", json.dumps(template)))
            db.execute("CREATE TABLE inbounds (tag TEXT, enable INTEGER, sniffing TEXT, node_id INTEGER, protocol TEXT)")
            db.executemany("INSERT INTO inbounds VALUES (?, ?, ?, ?, ?)", [
                ("existing-custom", 1, sniffing, None, "vless"),
                ("gui-client", 1, sniffing, None, "vless"),
                ("disabled", 0, "", None, "vless"),
                ("remote", 1, "", 1, "vless"),
                ("api", 1, "", None, "tunnel"),
            ])
        original = db_path.read_bytes()
        self.run_command("render", "--config", str(incoming))
        rules = json.loads(self.stdout.getvalue())["routing"]["rules"]
        self.assertEqual(rules[1]["inboundTag"], ["existing-custom", "gui-client"])
        self.assertEqual(rules[1]["outboundTag"], "blocked")
        self.assertEqual(db_path.read_bytes(), original)
        self.assertFalse((self.directory / "role-state.json").exists())

    def test_backup_defaults_detects_local_and_external_reality_inbounds(self) -> None:
        for mode, target, names, expected in (
            ("local", "127.0.0.1:9445", ["ru1.example.org"], {"reality_sni_mode": "local", "reality_local_target_port": 9445, "domain": "ru1.example.org"}),
            ("external", "www.microsoft.com:443", ["www.microsoft.com"], {"reality_sni": ["www.microsoft.com"], "reality_target": "www.microsoft.com:443"}),
        ):
            with self.subTest(mode=mode):
                db_path = self.directory / f"backup-{mode}.db"
                with closing(sqlite3.connect(db_path)) as db, db:
                    db.execute("CREATE TABLE settings (key TEXT, value TEXT)")
                    db.execute("INSERT INTO settings VALUES ('webListen', '127.0.0.1')")
                    db.execute("CREATE TABLE inbounds (enable INTEGER, protocol TEXT, stream_settings TEXT)")
                    stream = json.dumps({
                        "network": "tcp", "security": "reality",
                        "realitySettings": {"serverNames": names, "target": target},
                    })
                    db.execute("INSERT INTO inbounds VALUES (1, 'vless', ?)", (stream,))
                defaults = cli.backup_defaults(db_path)
                for key, value in expected.items():
                    self.assertEqual(defaults[key], value)
        # Invalid JSON / missing inbounds table in backup_defaults returns {}.
        bad_db = self.directory / "backup-bad.db"
        with closing(sqlite3.connect(bad_db)) as db, db:
            db.execute("CREATE TABLE settings (key TEXT, value TEXT)")
            db.execute("CREATE TABLE inbounds (enable INTEGER, protocol TEXT, stream_settings TEXT)")
            db.execute("INSERT INTO inbounds VALUES (1, 'vless', 'not-json')")
        self.assertEqual(cli._backup_reality_defaults(bad_db), {})
        no_table_db = self.directory / "backup-empty.db"
        with closing(sqlite3.connect(no_table_db)):
            pass
        self.assertEqual(cli._backup_reality_defaults(no_table_db), {})

    def test_change_reality_sni_switches_transit_between_local_and_external(self) -> None:
        from contextlib import nullcontext
        import yaml
        from setup3ui.config import validate_config

        shutil.copytree(ASSETS / "roles", self.directory / "roles")
        config_path = self.directory / "config.yml"
        local_cfg = validate_config({
            "role": "transit", "domain": "ru1.example.org", "email": "ops@example.org",
            "install_dir": str(self.directory), "transit": {"allow_pending_exits": True},
        })
        (self.directory / "compose.yml").write_text("services: {}\n")
        (self.directory / "db").mkdir(exist_ok=True)
        (self.directory / "db" / "x-ui.db").write_bytes(b"db")
        config_path.write_text(yaml.safe_dump(local_cfg))
        with (
            patch("sys.stdin.isatty", return_value=True),
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.check_root_owned_directory"),
            patch("setup3ui.deploy.reconfigure.apply_config") as apply,
            patch("setup3ui.interactive.ask_reality_sni", return_value={"reality_sni": ["www.microsoft.com"], "reality_target": "www.microsoft.com:443"}),
            patch("builtins.input", side_effect=["external", "y"]),
        ):
            self.run_command("reality-sni")
        applied = apply.call_args.args[2]
        self.assertEqual(applied["reality_sni_mode"], "external")
        self.assertEqual(applied["reality_sni"], ["www.microsoft.com"])

        # Same mode (local -> local) prints "Settings already match." and skips apply.
        with (
            patch("sys.stdin.isatty", return_value=True),
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.check_root_owned_directory"),
            patch("setup3ui.deploy.reconfigure.apply_config") as apply_noop,
            patch("builtins.input", side_effect=["local"]),
        ):
            self.run_command("reality-sni")
        apply_noop.assert_not_called()
        self.assertIn("Settings already match.", self.stdout.getvalue())

        # External -> local switches cleanly.
        ext_cfg = validate_config({
            "role": "transit", "domain": "ru1.example.org", "email": "ops@example.org",
            "install_dir": str(self.directory), "reality_sni_mode": "external",
            "reality_sni": ["www.microsoft.com"], "transit": {"allow_pending_exits": True},
        })
        config_path.write_text(yaml.safe_dump(ext_cfg))
        with (
            patch("sys.stdin.isatty", return_value=True),
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.check_root_owned_directory"),
            patch("setup3ui.deploy.reconfigure.apply_config") as apply_local,
            patch("builtins.input", side_effect=["local", "y"]),
        ):
            self.run_command("reality-sni")
        self.assertEqual(apply_local.call_args.args[2]["reality_sni_mode"], "local")

    def test_use_installed_settings_preserves_transit_reality_mode_when_omitted(self) -> None:
        from setup3ui.config import validate_config

        shutil.copytree(ASSETS / "roles", self.directory / "roles", dirs_exist_ok=True)
        current = validate_config({
            "role": "transit", "domain": "ru1.example.org", "email": "ops@example.org",
            "install_dir": str(self.directory), "reality_sni_mode": "external",
            "reality_sni": ["www.microsoft.com"], "transit": {"allow_pending_exits": True},
        })
        raw = {"role": "transit", "domain": "ru1.example.org", "email": "ops@example.org", "install_dir": str(self.directory), "transit": {"allow_pending_exits": True}}
        candidate = validate_config(raw)
        preserved = cli._use_installed_settings(raw, current, candidate)
        self.assertEqual(preserved["reality_sni_mode"], "external")
        self.assertEqual(preserved["reality_sni"], ["www.microsoft.com"])

    def test_node_remove_and_replace_dispatch(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = {
                "role": "panel", "https": "caddy", "domain": "example.org", "email": "ops@example.org",
                "panel_domain": "master.example.org", "subscription_domain": "gateway.example.org",
            }
            api = object()
            with (
                patch("setup3ui.deploy.managed.operation_lock", return_value=nullcontext()),
                patch("setup3ui.deploy.managed.managed_directory", return_value=root),
                patch.object(cli, "read_config", return_value=config),
                patch("setup3ui.deploy.reconfigure._login", return_value=api),
                patch("setup3ui.deploy.lifecycle.remove_panel_node") as remove_fn,
                patch("setup3ui.deploy.lifecycle.replace_panel_node") as replace_fn,
            ):
                cli.main(["node", "remove", "--name", "RU1", "--yes", "--install-dir", str(root)])
                remove_fn.assert_called_once()
                self.assertEqual(remove_fn.call_args.args[3], "RU1")
                self.assertTrue(remove_fn.call_args.kwargs["confirmed"])

                cli.main([
                    "node", "replace", "--name", "RU1", "--url", "https://ru1.example.org/p/",
                    "--token-file", "/root/ru1.token", "--inbound", "all", "--no-reattach-clients",
                    "--yes", "--install-dir", str(root),
                ])
                replace_fn.assert_called_once()
                self.assertEqual(replace_fn.call_args.args[3]["name"], "RU1")
                self.assertTrue(replace_fn.call_args.kwargs["confirmed"])
                self.assertFalse(replace_fn.call_args.kwargs["reattach_clients"])

            with self.assertRaises(SystemExit) as bad:
                cli.main(["node", "remove", "--name", "bad name", "--yes", "--install-dir", str(root)])
            self.assertEqual(bad.exception.code, 1)

    def test_config_keeps_interactive_unless_non_interactive_flag_is_passed(self) -> None:
        from contextlib import nullcontext
        from setup3ui import cli

        fresh_dir = self.directory / "fresh"
        fresh_cfg = self.directory / "fresh.yml"
        fresh_cfg.write_text(
            f"install_dir: {fresh_dir}\ndomain: example.org\nemail: fixture@example.org\n"
            "reality: true\nreality_sni: [www.cloudflare.com]\nreality_target: www.cloudflare.com:443\n",
            encoding="utf-8",
        )
        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=True),
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.install.install") as install_fn,
        ):
            cli.main(["install", "--config", str(fresh_cfg), "--install-dir", str(fresh_dir)])
            self.assertTrue(install_fn.call_args.kwargs["interactive"])
            cli.main(["install", "--config", str(fresh_cfg), "--install-dir", str(fresh_dir), "--non-interactive"])
            self.assertFalse(install_fn.call_args.kwargs["interactive"])

        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=True),
            self.assertRaises(SystemExit) as error,
        ):
            self.run_command("install", "--non-interactive")
        self.assertEqual(error.exception.code, 2)
        self.assertIn("install requires --config.", self.stderr.getvalue())

        installed_cfg = self.directory / "config.yml"
        installed_cfg.write_text(
            f"install_dir: {self.directory}\ndomain: example.org\nemail: fixture@example.org\n"
            "reality: true\nreality_sni: [www.cloudflare.com]\nreality_target: www.cloudflare.com:443\n",
            encoding="utf-8",
        )
        desired_cfg = self.directory / "desired.yml"
        desired_cfg.write_text(
            f"install_dir: {self.directory}\ndomain: example.org\nemail: fixture@example.org\n"
            "reality: true\nreality_sni: [tls.example.org]\nreality_target: tls.example.org:443\n",
            encoding="utf-8",
        )
        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=True),
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=self.directory),
            patch("setup3ui.deploy.reconfigure.apply_config") as apply_fn,
        ):
            self.run_command("install", "--config", str(desired_cfg))
            self.assertTrue(apply_fn.call_args.kwargs["interactive"])
            self.run_command("install", "--config", str(desired_cfg), "--non-interactive")
            self.assertFalse(apply_fn.call_args.kwargs["interactive"])

        auth_cfg = self.directory / "auth.yml"
        auth_cfg.write_text("{}\n", encoding="utf-8")
        panel_cfg = {"role": "panel", "https": "certbot", "panel_domain": "master.example.org", "panel_port": 2053}
        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=True),
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=self.directory),
            patch.object(cli, "read_config", return_value=panel_cfg),
            patch("setup3ui.deploy.reconfigure._login") as login_fn,
            patch("setup3ui.panel.clients.prepare_client") as client_fn,
            patch("setup3ui.deploy.lifecycle.add_panel_node"),
        ):
            cli.main(["client", "add", "--name", "u1", "--inbound", "all", "--install-dir", str(self.directory), "--config", str(auth_cfg)])
            self.assertTrue(login_fn.call_args.kwargs["interactive"])
            client_fn.assert_called_once()
            cli.main(["client", "add", "--name", "u1", "--inbound", "all", "--install-dir", str(self.directory), "--config", str(auth_cfg), "--non-interactive"])
            self.assertFalse(login_fn.call_args.kwargs["interactive"])

            cli.main(["node", "add", "--name", "N1", "--url", "https://n1.example.org/p/", "--token-file", str(auth_cfg), "--inbound", "all", "--install-dir", str(self.directory), "--config", str(auth_cfg)])
            self.assertTrue(login_fn.call_args.kwargs["interactive"])
            cli.main(["node", "add", "--name", "N1", "--url", "https://n1.example.org/p/", "--token-file", str(auth_cfg), "--inbound", "all", "--install-dir", str(self.directory), "--config", str(auth_cfg), "--non-interactive"])
            self.assertFalse(login_fn.call_args.kwargs["interactive"])

    def test_cdn_subcommand_dispatch_exits_cleanly_on_help(self) -> None:
        with self.assertRaises(SystemExit) as helped:
            cli.main(["cdn", "--help"])
        self.assertEqual(helped.exception.code, 0)
        self.assertIn("Manage CDN XHTTP backends", self.stdout.getvalue())
