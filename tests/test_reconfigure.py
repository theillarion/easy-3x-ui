"""Check managed configuration changes and rollback against temporary files."""

import json
import subprocess
from contextlib import ExitStack, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import call, patch

import yaml

from setup3ui.config import validate_config
from setup3ui.deploy import reconfigure
from setup3ui.deploy.caddy import render_caddy

VALIDATE = (
    "exec", "-T", "caddy", "caddy", "validate", "--adapter", "caddyfile", "--config",
    "/etc/caddy/candidate.Caddyfile",
)
RELOAD = ("exec", "-T", "caddy", "caddy", "reload", "--config", "/etc/caddy/Caddyfile")


class ReconfigureTests(TestCase):
    def setUp(self) -> None:
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.current = validate_config(
            {"https": "caddy", "domain": "example.org", "email": "fixture@example.org"}
        )
        self.caddyfile = self.root / "caddy-config" / "Caddyfile"
        self.caddyfile.parent.mkdir()
        self.original_caddy = render_caddy(self.current)
        self.caddyfile.write_text(self.original_caddy, encoding="utf-8")
        self.config = self.root / "config.yml"
        self.config.write_text(yaml.safe_dump(self.current), encoding="utf-8")
        self.compose_yaml = self.root / "compose.yml"
        self.compose_yaml.write_text("services: {}\n", encoding="utf-8")
        self.db = self.root / "db" / "x-ui.db"
        self.db.parent.mkdir()
        self.db.write_bytes(b"original database")
        self.backup = self.root / "backup"
        self.backup.mkdir()
        # Mirror the files backup_installation copies for an installation without a role.
        (self.backup / "Caddyfile").write_text(self.original_caddy, encoding="utf-8")
        (self.backup / "x-ui.db").write_bytes(self.db.read_bytes())
        (self.backup / "config.yml").write_bytes(self.config.read_bytes())
        (self.backup / "compose.yml").write_bytes(self.compose_yaml.read_bytes())
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(redirect_stdout(StringIO()))
        self.listeners = stack.enter_context(
            patch.object(reconfigure, "tcp_listeners", return_value=[])
        )
        self.dns = stack.enter_context(patch.object(reconfigure, "check_dns"))
        self.snapshot = stack.enter_context(
            patch.object(reconfigure, "backup_installation", return_value=self.backup)
        )
        self.restore = stack.enter_context(
            patch.object(reconfigure, "restore_snapshot", wraps=reconfigure.restore_snapshot)
        )
        self.health = stack.enter_context(patch.object(reconfigure, "_panel_health"))
        self.compose = stack.enter_context(patch.object(reconfigure, "compose"))
        self.authenticate = reconfigure._login
        self.login = stack.enter_context(patch.object(reconfigure, "_login"))

    def test_web_change_reloads_caddy_and_updates_config(self) -> None:
        desired = self.current | {"panel_domain": "other.example.org"}
        with patch.object(reconfigure, "configure_panel_tls") as tls:
            reconfigure.apply_config(
                self.root, self.current, desired, {}, interactive=False
            )
        self.snapshot.assert_called_once_with(self.root)
        self.dns.assert_called_once_with(["other.example.org", "gateway.example.org"])
        self.health.assert_called_once_with(self.root, desired)
        tls.assert_called_once_with(
            self.root,
            "other.example.org",
            2053,
            "gateway.example.org",
            2096,
            tls_at_panel=False,
            subscription_enabled=None,
        )
        self.assertIn("other.example.org", self.caddyfile.read_text(encoding="utf-8"))
        self.assertEqual(
            yaml.safe_load(self.config.read_text(encoding="utf-8")), desired
        )
        self.assertFalse(self.caddyfile.with_name("candidate.Caddyfile").exists())
        self.login.assert_not_called()

    def fail_first_health_check(self) -> None:
        # The new configuration is unreachable; the restored one passes.
        def unhealthy(*_args: object) -> None:
            self.health.side_effect = None
            raise ValueError("HTTPS check failed")

        self.health.side_effect = unhealthy

    def test_unhealthy_web_change_restores_caddy_and_database(self) -> None:
        def write_new_database(*args: object, **kwargs: object) -> None:
            self.db.write_bytes(b"new database")
            self.db.with_name("x-ui.db-wal").write_bytes(b"stale journal")

        desired = self.current | {"panel_domain": "other.example.org"}
        self.fail_first_health_check()
        output = StringIO()
        with (
            patch.object(
                reconfigure, "configure_panel_tls", side_effect=write_new_database
            ),
            redirect_stdout(output),
            self.assertRaisesRegex(ValueError, "HTTPS check failed"),
        ):
            reconfigure.apply_config(self.root, self.current, desired, {})
        self.restore.assert_called_once_with(self.root, self.backup)
        self.assertEqual(self.db.read_bytes(), b"original database")
        self.assertFalse(self.db.with_name("x-ui.db-wal").exists())
        self.assertEqual(
            self.caddyfile.read_text(encoding="utf-8"), self.original_caddy
        )
        self.assertEqual(
            yaml.safe_load(self.config.read_text(encoding="utf-8")), self.current
        )
        self.assertEqual(
            self.compose.call_args_list[-3:],
            [
                call(self.root, "stop", "panel"),
                call(self.root, *RELOAD),
                call(self.root, "up", "-d", "--no-deps", "panel"),
            ],
        )
        self.assertEqual(
            self.health.call_args_list,
            [call(self.root, desired), call(self.root, self.current)],
        )
        self.assertIn(
            f"Previous installation restored. Backup: {self.backup}.", output.getvalue()
        )

    def test_unhealthy_inbound_change_restores_snapshot_without_role(self) -> None:
        current = self.current | {"direct_xhttp": True, "direct_xhttp_tag": "xhttp-existing"}
        desired = current | {"direct_xhttp_path": "/new"}
        entries = [{
            "id": 1, "tag": "xhttp-existing", "remark": "Existing", "protocol": "vless",
            "settings": {"clients": [{"email": "existing-client"}]},
            "streamSettings": {
                "network": "xhttp", "security": "reality",
                "realitySettings": {"privateKey": "fixture-key", "shortIds": ["fixture-short-id"]},
                "xhttpSettings": {"path": "/"},
            },
        }]

        def update(endpoint: str, *args: object, **kwargs: object) -> list[dict[str, object]]:
            if "update" in endpoint:
                self.db.write_bytes(b"new database")
                self.db.with_name("x-ui.db-journal").write_bytes(b"stale journal")
            return entries

        self.login.return_value.call.side_effect = update
        self.fail_first_health_check()
        output = StringIO()
        with (
            redirect_stdout(output),
            self.assertRaisesRegex(ValueError, "HTTPS check failed"),
        ):
            reconfigure.apply_config(self.root, current, desired, {})
        self.restore.assert_called_once_with(self.root, self.backup)
        self.assertEqual(
            self.compose.call_args_list,
            [call(self.root, "stop", "panel"), call(self.root, "up", "-d", "--no-deps", "panel")],
        )
        self.assertEqual(
            self.health.call_args_list,
            [call(self.root, desired), call(self.root, current)],
        )
        self.assertEqual(self.db.read_bytes(), b"original database")
        self.assertFalse(self.db.with_name("x-ui.db-journal").exists())
        self.assertEqual(
            self.caddyfile.read_text(encoding="utf-8"), self.original_caddy
        )
        self.assertIn(
            f"Previous installation restored. Backup: {self.backup}.", output.getvalue()
        )

    def test_unreachable_panel_after_rollback_reports_failed_rollback(self) -> None:
        desired = self.current | {"panel_domain": "other.example.org"}
        apply_error = ValueError("HTTPS check failed")
        # Messages that already end with a period must not produce a double one.
        rollback_error = ValueError("Restored panel is unreachable.")

        def health(_directory: Path, config: dict) -> None:
            raise apply_error if config is desired else rollback_error

        self.health.side_effect = health
        output = StringIO()
        with (
            patch.object(reconfigure, "configure_panel_tls"),
            redirect_stdout(output),
            self.assertRaises(ValueError) as failure,
        ):
            reconfigure.apply_config(self.root, self.current, desired, {})
        self.assertEqual(
            str(failure.exception),
            "Could not roll back. Apply failed: HTTPS check failed. "
            f"Rollback failed: Restored panel is unreachable. Backup: {self.backup}.",
        )
        self.assertIs(failure.exception.__cause__, rollback_error)
        self.restore.assert_called_once_with(self.root, self.backup)
        self.assertEqual(self.db.read_bytes(), b"original database")
        self.assertEqual(
            self.caddyfile.read_text(encoding="utf-8"), self.original_caddy
        )
        self.assertEqual(
            self.compose.call_args_list[-3:],
            [
                call(self.root, "stop", "panel"),
                call(self.root, *RELOAD),
                call(self.root, "up", "-d", "--no-deps", "panel"),
            ],
        )
        self.assertEqual(
            self.health.call_args_list,
            [call(self.root, desired), call(self.root, self.current)],
        )
        self.assertNotIn("Previous installation restored", output.getvalue())

    def test_unhealthy_caddy_change_restores_caddyfile_without_stopping_panel(self) -> None:
        desired = self.current | {"email": "other@example.org"}
        self.fail_first_health_check()
        output = StringIO()
        with (
            redirect_stdout(output),
            self.assertRaisesRegex(ValueError, "HTTPS check failed"),
        ):
            reconfigure.apply_config(self.root, self.current, desired, {})
        self.assertEqual(
            self.caddyfile.read_text(encoding="utf-8"), self.original_caddy
        )
        self.assertEqual(
            self.compose.call_args_list,
            [call(self.root, *VALIDATE), call(self.root, *RELOAD), call(self.root, *RELOAD)],
        )
        self.assertEqual(
            self.health.call_args_list, [call(self.root, desired), call(self.root, self.current)]
        )
        self.restore.assert_not_called()
        self.assertEqual(self.db.read_bytes(), b"original database")
        self.assertIn(
            f"Previous installation restored. Backup: {self.backup}.", output.getvalue()
        )

    def test_unreachable_after_caddy_rollback_reports_failed_rollback(self) -> None:
        desired = self.current | {"email": "other@example.org"}
        apply_error = ValueError("HTTPS check failed")
        rollback_error = ValueError("Restored Caddy route is unreachable")

        def health(_directory: Path, config: dict) -> None:
            raise apply_error if config is desired else rollback_error

        self.health.side_effect = health
        output = StringIO()
        with redirect_stdout(output), self.assertRaises(ValueError) as failure:
            reconfigure.apply_config(self.root, self.current, desired, {})
        self.assertEqual(
            str(failure.exception),
            "Could not roll back. Apply failed: HTTPS check failed. "
            f"Rollback failed: Restored Caddy route is unreachable. Backup: {self.backup}.",
        )
        self.assertIs(failure.exception.__cause__, rollback_error)
        self.assertNotIn("Previous installation restored", output.getvalue())
        self.assertEqual(
            self.compose.call_args_list,
            [call(self.root, *VALIDATE), call(self.root, *RELOAD), call(self.root, *RELOAD)],
        )
        self.assertEqual(
            self.caddyfile.read_text(encoding="utf-8"), self.original_caddy
        )
        self.restore.assert_not_called()

    def test_interrupted_change_names_the_interruption_when_rollback_fails(self) -> None:
        desired = self.current | {"panel_domain": "other.example.org"}

        def interrupted(*_args: object, **_kwargs: object) -> None:
            self.db.write_bytes(b"new database")
            raise KeyboardInterrupt

        self.health.side_effect = ValueError("Restored panel is unreachable")
        with (
            patch.object(reconfigure, "configure_panel_tls", side_effect=interrupted),
            self.assertRaises(ValueError) as failure,
        ):
            reconfigure.apply_config(self.root, self.current, desired, {})
        self.assertEqual(
            str(failure.exception),
            "Could not roll back. Apply failed: KeyboardInterrupt. "
            f"Rollback failed: Restored panel is unreachable. Backup: {self.backup}.",
        )
        self.restore.assert_called_once_with(self.root, self.backup)
        self.assertEqual(self.db.read_bytes(), b"original database")

    def test_rejected_caddyfile_stops_before_writing_without_rollback(self) -> None:
        rejected = subprocess.CalledProcessError(1, "docker")
        self.compose.side_effect = rejected
        output = StringIO()
        with (
            redirect_stdout(output),
            self.assertRaises(subprocess.CalledProcessError) as failure,
        ):
            reconfigure.apply_config(
                self.root, self.current, self.current | {"email": "other@example.org"}, {}
            )
        self.assertIs(failure.exception, rejected)
        self.compose.assert_called_once_with(self.root, *VALIDATE)
        self.health.assert_not_called()
        self.restore.assert_not_called()
        self.assertEqual(
            self.caddyfile.read_text(encoding="utf-8"), self.original_caddy
        )
        self.assertFalse(self.caddyfile.with_name("candidate.Caddyfile").exists())
        self.assertEqual(self.db.read_bytes(), b"original database")
        self.assertNotIn("Previous installation restored", output.getvalue())

    def test_port_conflicts_and_mode_changes_stop_before_backup(self) -> None:
        with self.assertRaisesRegex(ValueError, "Changing https"):
            reconfigure.apply_config(
                self.root, self.current, self.current | {"https": "certbot"}, {}
            )
        backend = {
            "provider": "yandex",
            "edge": "edge.example.org",
            "origin": "node.example.org",
            "path": "/test",
            "port": 8080,
        }
        self.listeners.return_value = [(8080, "127.0.0.1:8080", ["something (PID 8)"])]
        with self.assertRaisesRegex(ValueError, "TCP port 8080 is in use .*PID 8"):
            reconfigure.apply_config(
                self.root, self.current, self.current | {"cdn": [backend]}, {}
            )
        with self.assertRaisesRegex(ValueError, "Keep existing CDN ports"):
            reconfigure.apply_config(
                self.root, self.current | {"cdn": [backend]}, self.current, {}
            )
        self.snapshot.assert_not_called()
        self.compose.assert_not_called()

    def test_inbound_is_selected_by_tag_and_remark_is_printed(self) -> None:
        api = self.login.return_value
        api.call.return_value = [
            {"tag": "desired", "remark": "Other inbound", "id": 1, "protocol": "vless"},
            {"tag": "other", "remark": "desired", "id": 2, "protocol": "vless"},
        ]
        output = StringIO()
        with redirect_stdout(output):
            inbound = reconfigure._inbound(api, "desired")
        self.assertEqual(inbound["id"], 1)
        self.assertIn("Inbound desired: Other inbound", output.getvalue())
        for received, error in (
            ([], "got 0"),
            ([inbound, inbound], "got 2"),
            ({}, "did not return its inbounds"),
        ):
            api.call.return_value = received
            with (
                self.subTest(received=received),
                self.assertRaisesRegex(ValueError, error),
            ):
                reconfigure._inbound(api, "desired")

    def test_login_requires_terminal_for_two_factor_and_accepts_code_interactively(self) -> None:
        with (
            patch.object(reconfigure, "settings", return_value={}),
            patch.object(reconfigure, "PanelAPI") as factory,
            patch.object(reconfigure.sys.stdin, "isatty", return_value=False) as isatty,
            patch.object(reconfigure.getpass, "getpass", side_effect=["fixture", "123456"]) as private_input,
            patch("builtins.input", return_value=" operator "),
        ):
            config = self.current | {"https": "certbot"}
            factory.return_value.needs_two_factor.return_value = True
            with self.assertRaisesRegex(ValueError, "Provide admin_username"):
                self.authenticate(self.root, config, {}, interactive=True)
            with self.assertRaisesRegex(ValueError, "2FA need a terminal"):
                self.authenticate(
                    self.root, config, {"admin_username": "operator", "admin_password": "fixture"}, interactive=False,
                )
            factory.return_value.login.assert_not_called()
            private_input.assert_not_called()
            isatty.return_value = True
            self.authenticate(self.root, config, {}, interactive=True)
        factory.assert_called_with("master.example.org", config["panel_port"], "/")
        factory.return_value.login.assert_called_once_with("operator", "fixture", "123456")

    def test_transport_changes_keep_clients_and_reality_keys_when_restarting_xray(self) -> None:
        current = self.current | {
            "reality": True, "direct_xhttp": True, "reality_tag": "tcp-existing",
            "direct_xhttp_tag": "xhttp-existing", "reality_address": "old.example.org",
        }
        desired = current | {
            "reality_sni": ["new.example.org"], "reality_target": "new.example.org:9443",
            "reality_address": "front.example.org", "direct_xhttp_path": "/new/",
        }
        entries = []
        for index, (network, tag) in enumerate((("raw", "tcp-existing"), ("xhttp", "xhttp-existing")), 1):
            stream = {
                "network": network, "security": "reality",
                "realitySettings": {"privateKey": "fixture-key", "shortIds": ["fixture-short-id"]},
            }
            if network == "raw":
                stream["externalProxy"] = [{"dest": "old.example.org", "port": 443}]
            else:
                stream["xhttpSettings"] = {"path": "/old/"}
            entries.append({
                "id": index, "tag": tag, "remark": tag, "protocol": "vless",
                "settings": {"clients": [{"email": "existing-client"}]},
                "streamSettings": json.dumps(stream) if network == "raw" else stream,
            })
        api = self.login.return_value
        api.call.return_value = entries
        reconfigure.apply_config(self.root, current, desired, {})
        updates = {args[0]: args[1] for args, _ in api.call.call_args_list if "update" in args[0]}
        self.assertEqual(set(updates), {"panel/api/inbounds/update/1", "panel/api/inbounds/update/2"})
        for entry in updates.values():
            self.assertEqual(entry["settings"]["clients"], [{"email": "existing-client"}])
            reality = entry["streamSettings"]["realitySettings"]
            self.assertEqual(reality["privateKey"], "fixture-key")
            self.assertEqual(reality["shortIds"], ["fixture-short-id"])
            self.assertEqual(reality["target"], "new.example.org:9443")
            self.assertEqual(reality["settings"]["serverName"], "new.example.org")
        self.assertEqual(entries[0]["streamSettings"]["externalProxy"][0]["dest"], "front.example.org")
        self.assertEqual(entries[1]["streamSettings"]["xhttpSettings"]["path"], "/new/")
        api.call.assert_called_with("panel/api/server/restartXrayService", {})
        self.assertEqual(yaml.safe_load(self.config.read_text()), desired)
