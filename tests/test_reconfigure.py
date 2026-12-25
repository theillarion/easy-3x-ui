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
            "id": 1, "tag": "xhttp-existing", "remark": "Existing", "protocol": "vless", "port": 8443,
            "settings": {"clients": [{"email": "existing-client"}]},
            "streamSettings": {
                "network": "xhttp", "security": "reality",
                "realitySettings": {"privateKey": "fixture-key", "shortIds": ["fixture-short-id"]},
                "xhttpSettings": {"path": "/"},
            },
        }]

        def update(endpoint: str, *args: object, **kwargs: object) -> list[dict[str, object]]:
            if "/hosts/" in endpoint:
                return [{"hosts": ["master.example.org"], "port": 8443, "remark": "master",
                         "security": "same", "isDisabled": False, "muxParams": '{"enabled":false}'}]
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

    def test_login_prompts_missing_fields_when_auth_has_other_keys_and_respects_non_interactive(self) -> None:
        with (
            patch.object(reconfigure, "settings", return_value={}),
            patch.object(reconfigure, "PanelAPI") as factory,
            patch.object(reconfigure.sys.stdin, "isatty", return_value=True),
            patch.object(reconfigure.getpass, "getpass", side_effect=["secret", "654321"]) as private_input,
            patch("builtins.input", return_value="admin") as prompt,
        ):
            config = self.current | {"https": "certbot"}
            factory.return_value.needs_two_factor.return_value = True
            with self.assertRaisesRegex(ValueError, "Provide admin_username"):
                self.authenticate(self.root, config, {"domain": "example.org"}, interactive=False)
            prompt.assert_not_called()
            private_input.assert_not_called()

            with self.assertRaisesRegex(ValueError, "2FA need a terminal"):
                self.authenticate(
                    self.root, config, {"admin_username": "admin", "admin_password": "secret"}, interactive=False,
                )
            private_input.assert_not_called()

            self.authenticate(self.root, config, {"domain": "example.org"}, interactive=True)
        factory.return_value.login.assert_called_once_with("admin", "secret", "654321")

    def test_login_prefers_ephemeral_admin_token_and_falls_back_on_error(self) -> None:
        import subprocess
        from types import SimpleNamespace

        config = self.current | {"https": "certbot"}
        with (
            patch.object(reconfigure, "settings", return_value={"webBasePath": "/p/"}),
            patch.object(reconfigure, "PanelAPI") as factory,
            patch.object(
                reconfigure, "compose",
                return_value=SimpleNamespace(stdout="apiToken: EphemeralAdminToken_123\n"),
            ) as compose_mock,
        ):
            api = self.authenticate(self.root, config, {}, interactive=False)
        self.assertIs(api, factory.return_value)
        factory.return_value.use_token.assert_called_once_with("EphemeralAdminToken_123")
        factory.return_value.login.assert_not_called()
        self.assertIn("-tokenScope", compose_mock.call_args.args)
        self.assertIn("admin", compose_mock.call_args.args)

        with patch.object(reconfigure, "compose", side_effect=subprocess.CalledProcessError(1, "docker")):
            self.assertIsNone(reconfigure._mint_local_admin_token(self.root))
        with patch.object(reconfigure, "compose", return_value=SimpleNamespace(stdout="no token here")):
            self.assertIsNone(reconfigure._mint_local_admin_token(self.root))

    def test_reality_fingerprint_migration_respects_overrides_and_is_repeatable(self) -> None:
        for network, template in (("tcp", "reality"), ("xhttp", "direct_xhttp")):
            for profile, custom, expected in (
                ("chrome", True, "chrome"), ("safari", False, "safari"), ("", False, "firefox"),
            ):
                with self.subTest(network=network, profile=profile, custom=custom):
                    settings = {"fingerprint": profile}
                    stream = {"network": network, "security": "reality", "realitySettings": {"settings": settings}}
                    config = {"inbound_templates": {template: "/custom.json"}} if custom else {}
                    for _ in range(2):
                        reconfigure._migrate_reality_fingerprint(stream, config)
                        self.assertEqual(settings["fingerprint"], expected)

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
                stream["realitySettings"]["settings"] = {"fingerprint": "chrome"}
                stream["externalProxy"] = [{"dest": "old.example.org", "port": 443}]
            else:
                stream["xhttpSettings"] = {"path": "/old/"}
            entries.append({
                "id": index, "tag": tag, "remark": tag, "protocol": "vless",
                "port": 8444 if network == "raw" else 8443,
                "settings": {"clients": [{"email": "existing-client"}]},
                "streamSettings": json.dumps(stream) if network == "raw" else stream,
                "subSortIndex": 7 if network == "xhttp" else 10,
            })
        api = self.login.return_value
        api.call.side_effect = lambda endpoint, *_args, **_kwargs: (
            [{"hosts": ["front.example.org"], "port": 8443, "remark": "front",
              "security": "same", "isDisabled": False, "muxParams": '{"enabled":false}'}]
            if "/hosts/" in endpoint else entries
        )
        reconfigure.apply_config(self.root, current, desired, {})
        updates = {args[0]: args[1] for args, _ in api.call.call_args_list if "update" in args[0]}
        self.assertEqual(set(updates), {"panel/api/inbounds/update/1", "panel/api/inbounds/update/2"})
        for entry in updates.values():
            self.assertEqual(entry["settings"]["clients"], [{"email": "existing-client"}])
            reality = entry["streamSettings"]["realitySettings"]
            self.assertEqual(reality["settings"]["fingerprint"], "firefox")
            self.assertEqual(reality["privateKey"], "fixture-key")
            self.assertEqual(reality["shortIds"], ["fixture-short-id"])
            self.assertEqual(reality["target"], "new.example.org:9443")
            self.assertEqual(reality["settings"]["serverName"], "new.example.org")
        self.assertEqual(updates["panel/api/inbounds/update/1"]["streamSettings"]["externalProxy"][0]["dest"], "front.example.org")
        self.assertEqual(updates["panel/api/inbounds/update/2"]["streamSettings"]["xhttpSettings"]["path"], "/new/")
        self.assertEqual(updates["panel/api/inbounds/update/1"]["subSortIndex"], 100_000_000)
        self.assertEqual(updates["panel/api/inbounds/update/2"]["subSortIndex"], 7)
        api.call.assert_any_call("panel/api/server/restartXrayService", {})
        self.assertEqual(yaml.safe_load(self.config.read_text()), desired)

    def test_transit_mode_switch_staging_and_rollback(self) -> None:
        import shutil
        from setup3ui import ASSETS

        shutil.copytree(ASSETS / "roles", self.root / "roles")
        shutil.copytree(ASSETS / "presets", self.root / "presets")
        www = self.root / "www"
        www.mkdir()
        (www / "index.html").write_bytes(b"<html>MediaFlow</html>")
        outbound = self.root / "exit.json"
        outbound.write_text(json.dumps({"tag": "exit-a", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]}}))
        ext_cfg = validate_config({
            "role": "transit", "domain": "ru1.example.org", "email": "fixture@example.org",
            "install_dir": str(self.root), "reality_sni_mode": "external",
            "reality_sni": ["www.microsoft.com"], "pinned_exits_enabled": False,
            "transit": {"outbound_files": [str(outbound)]},
        })
        loc_cfg = validate_config({
            "role": "transit", "domain": "ru1.example.org", "email": "fixture@example.org",
            "install_dir": str(self.root), "reality_sni_mode": "local",
            "pinned_exits_enabled": False,
            "transit": {"outbound_files": [str(outbound)]},
        })
        ext_caddy = render_caddy(ext_cfg)
        self.caddyfile.write_text(ext_caddy, encoding="utf-8")
        (self.backup / "Caddyfile").write_text(ext_caddy, encoding="utf-8")
        self.config.write_text(yaml.safe_dump(ext_cfg), encoding="utf-8")
        (self.backup / "config.yml").write_text(self.config.read_text(), encoding="utf-8")

        entries = [
            {
                "id": 1, "tag": "in-8444-tcp", "remark": ext_cfg["reality_remark"], "protocol": "vless", "port": 8444, "enable": True,
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
                "settings": {"clients": [{"email": "c1"}]},
                "streamSettings": {
                    "network": "tcp", "security": "reality",
                    "realitySettings": {"privateKey": "k1", "shortIds": ["s1"], "serverNames": ["www.microsoft.com"], "target": "www.microsoft.com:443", "settings": {"serverName": "www.microsoft.com"}},
                    "externalProxy": [{"dest": "ru1.example.org", "port": 443}],
                },
            },
            {
                "id": 2, "tag": "in-8443-xhttp", "remark": ext_cfg["direct_xhttp_remark"], "protocol": "vless", "port": 8443, "enable": True,
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
                "settings": {"clients": [{"email": "c2"}]},
                "streamSettings": {
                    "network": "xhttp", "security": "reality",
                    "realitySettings": {"privateKey": "k2", "shortIds": ["s2"], "serverNames": ["www.microsoft.com"], "target": "www.microsoft.com:443", "settings": {"serverName": "www.microsoft.com"}},
                    "xhttpSettings": {"path": "/"},
                },
            },
        ]
        api = self.login.return_value
        api.call.side_effect = lambda endpoint, *_a, **_k: (
            [{"hosts": ["ru1.example.org"], "port": 443 if endpoint.endswith("/1") else 8443,
              "remark": "ru1", "security": "same", "isDisabled": False,
              **({} if endpoint.endswith("/1") else {"muxParams": '{"enabled":false}'})}]
            if "/hosts/" in endpoint else entries
        )
        fake_transit = type("T", (), {
            "update": type("U", (), {"changes_xray": False, "changes_settings": False, "previous": {}, "plan": type("P", (), {"state": {}, "template": {}})()})(),
            "transition": False, "tags": ["in-8444-tcp", "in-8443-xhttp"], "exits": frozenset(["exit-a"]),
        })()

        # Locked transit keys remain rejected.
        with self.assertRaisesRegex(ValueError, "Keep the existing client transports"):
            reconfigure.apply_config(self.root, ext_cfg, ext_cfg | {"direct_xhttp_path": "/bad"}, {})

        # Busy port 9443 or foreign port 80 blocks transition.
        self.listeners.return_value = [(9443, "127.0.0.1:9443", ["python3 (PID 1)"])]
        with self.assertRaisesRegex(ValueError, "TCP port 9443 is in use"):
            reconfigure.apply_config(self.root, ext_cfg, loc_cfg, {})
        self.listeners.return_value = [(80, "0.0.0.0:80", ["nginx (PID 2)"])]
        with self.assertRaisesRegex(ValueError, "TCP port 80 for ACME HTTP-01"):
            reconfigure.apply_config(self.root, ext_cfg, loc_cfg, {})
        self.listeners.return_value = []

        # Staging failure rolls back Caddyfile without stopping panel.
        with (
            patch.object(reconfigure, "prepare_transit", return_value=fake_transit),
            patch.object(reconfigure, "finish_role"),
            patch.object(reconfigure, "verify_local_reality_target", side_effect=ValueError("ACME failed")),
            self.assertRaisesRegex(ValueError, "ACME failed"),
        ):
            reconfigure.apply_config(self.root, ext_cfg, loc_cfg, {})
        self.assertEqual(self.caddyfile.read_text(encoding="utf-8"), ext_caddy)
        self.assertFalse(any("stop" in c.args for c in self.compose.call_args_list))

        # Successful external -> local updates both inbounds and switches Caddyfile.
        with (
            patch.object(reconfigure, "prepare_transit", return_value=fake_transit),
            patch.object(reconfigure, "finish_role"),
            patch.object(reconfigure, "verify_local_reality_target") as verify_local,
        ):
            reconfigure.apply_config(self.root, ext_cfg, loc_cfg, {})
        verify_local.assert_called_once_with("ru1.example.org", 9443, www)
        self.assertIn("https://ru1.example.org:9443 {", self.caddyfile.read_text(encoding="utf-8"))
        updates = {args[0]: args[1] for args, _ in api.call.call_args_list if "update" in args[0]}
        self.assertEqual(set(updates), {"panel/api/inbounds/update/1", "panel/api/inbounds/update/2"})
        for entry in updates.values():
            self.assertEqual(entry["streamSettings"]["realitySettings"]["serverNames"], ["ru1.example.org"])
            self.assertEqual(entry["streamSettings"]["realitySettings"]["target"], "127.0.0.1:9443")

        # Switching local -> external runs loop check and probes before changing Caddy/inbounds.
        self.caddyfile.write_text(render_caddy(loc_cfg), encoding="utf-8")
        self.config.write_text(yaml.safe_dump(loc_cfg), encoding="utf-8")
        api.call.reset_mock()
        # External TLS probe failure prevents switching local -> external.
        with (
            patch.object(reconfigure, "prepare_transit", return_value=fake_transit),
            patch.object(reconfigure, "check_external_target_loop"),
            patch.object(reconfigure, "probe", return_value=type("P", (), {"name": "www.microsoft.com", "milliseconds": None, "error": "timeout"})()),
            patch.object(reconfigure, "report_probes", return_value=[]),
            self.assertRaisesRegex(ValueError, "configured REALITY SNI failed"),
        ):
            reconfigure.apply_config(self.root, loc_cfg, ext_cfg, {})

        with (
            patch.object(reconfigure, "prepare_transit", return_value=fake_transit),
            patch.object(reconfigure, "finish_role"),
            patch.object(reconfigure, "check_external_target_loop") as loop_check,
            patch.object(reconfigure, "probe", return_value=type("P", (), {"name": "www.microsoft.com", "milliseconds": 5, "error": ""})()),
            patch.object(reconfigure, "report_probes", return_value=["www.microsoft.com"]),
        ):
            reconfigure.apply_config(self.root, loc_cfg, ext_cfg, {})
        loop_check.assert_called_once_with(ext_cfg, require_resolution=True)
        self.assertIn("\nru1.example.org {", self.caddyfile.read_text(encoding="utf-8"))
        self.assertNotIn("127.0.0.1:9443", self.caddyfile.read_text(encoding="utf-8"))

    def test_reconfigure_exit_updates_sniffing_route_only_in_place(self) -> None:
        import shutil
        from setup3ui import ASSETS
        shutil.copytree(ASSETS / "roles", self.root / "roles")
        shutil.copytree(ASSETS / "presets", self.root / "presets")
        exit_cfg = validate_config({
            "role": "exit", "https": "caddy", "domain": "en1.example.org", "email": "ops@example.org",
            "reality": True, "direct_xhttp": True, "install_dir": str(self.root),
            "reality_sni": ["www.microsoft.com"], "exit_client": False, "warp": False,
        })
        self.config.write_text(yaml.safe_dump(exit_cfg), encoding="utf-8")
        (self.backup / "config.yml").write_text(self.config.read_text(), encoding="utf-8")
        entries = [
            {
                "id": 1, "tag": "in-8444-tcp", "remark": exit_cfg["reality_remark"], "protocol": "vless", "port": 8444, "enable": True,
                "sniffing": json.dumps({"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True}),
                "settings": {"clients": [{"id": "c1-uuid", "email": "c1"}]},
                "streamSettings": json.dumps({
                    "network": "tcp", "security": "reality",
                    "realitySettings": {"privateKey": "k1", "shortIds": ["s1"], "serverNames": ["www.microsoft.com"], "target": "www.microsoft.com:443", "settings": {"serverName": "www.microsoft.com"}},
                    "externalProxy": [{"dest": "en1.example.org", "port": 443}],
                }),
            },
            {
                "id": 2, "tag": "in-8443-xhttp", "remark": exit_cfg["direct_xhttp_remark"], "protocol": "vless", "port": 8443, "enable": True,
                "sniffing": json.dumps({"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True}),
                "settings": {"clients": [{"id": "c2-uuid", "email": "c2"}]},
                "streamSettings": json.dumps({
                    "network": "xhttp", "security": "reality",
                    "realitySettings": {"privateKey": "k2", "shortIds": ["s2"], "serverNames": ["www.microsoft.com"], "target": "www.microsoft.com:443", "settings": {"serverName": "www.microsoft.com"}},
                    "xhttpSettings": {"path": "/"},
                }),
            },
            {
                "id": 99, "tag": "manual-gui", "remark": "Manual", "protocol": "vless", "port": 12345, "enable": True,
                "sniffing": json.dumps({"enabled": True, "destOverride": ["http"], "routeOnly": True}),
                "settings": {"clients": []},
                "streamSettings": json.dumps({"network": "tcp", "security": "none"}),
            },
        ]
        api = self.login.return_value

        def fake_api(endpoint, *_a, **_k):
            if endpoint == "panel/api/hosts/byInbound/2":
                return [{"hosts": ["en1.example.org"], "port": 8443, "remark": "en1", "security": "same", "isDisabled": False, "muxParams": '{"enabled":false}'}]
            if endpoint == "panel/api/hosts/byInbound/1":
                return [{"hosts": ["en1.example.org"], "port": 443, "remark": "en1", "security": "same", "isDisabled": False}]
            if endpoint == "panel/api/inbounds/list":
                return entries
            if endpoint.startswith("panel/api/inbounds/update/"):
                inbound_id = int(endpoint.rsplit("/", 1)[-1])
                updated = _a[0]
                for idx, item in enumerate(entries):
                    if item["id"] == inbound_id:
                        entries[idx] = updated
            return {}

        api.call.side_effect = fake_api
        fake_update = type("U", (), {"changes_xray": False, "changes_settings": False, "previous": {"role": "exit"}, "plan": type("P", (), {"state": {"role": "exit"}, "template": {}})()})()
        with patch.object(reconfigure, "prepare_role", return_value=fake_update), patch.object(reconfigure, "finish_role"):
            reconfigure.apply_config(self.root, exit_cfg, exit_cfg, {}, interactive=False)
        updates = [c.args[0] for c in api.call.call_args_list if c.args[0].startswith("panel/api/inbounds/update/")]
        self.assertEqual(updates, ["panel/api/inbounds/update/1", "panel/api/inbounds/update/2"])
        self.assertFalse(entries[0]["sniffing"]["routeOnly"])
        self.assertTrue(entries[0]["enable"])
        self.assertTrue(entries[0]["excludeFromSub"])
        self.assertFalse(entries[1]["sniffing"]["routeOnly"])
        self.assertFalse(entries[1]["enable"])
        self.assertTrue(entries[1]["excludeFromSub"])
        self.assertTrue(json.loads(entries[2]["sniffing"])["routeOnly"])
        self.assertEqual(entries[0]["settings"]["clients"], [{"id": "c1-uuid", "email": "c1"}])

        # Second run is idempotent with no inbound updates.
        api.call.reset_mock()
        with (
            patch.object(reconfigure, "prepare_role", return_value=fake_update),
            patch.object(reconfigure, "finish_role"),
            patch.object(reconfigure, "verify_running_xray"),
        ):
            reconfigure.apply_config(self.root, exit_cfg, exit_cfg, {}, interactive=False)
        self.assertFalse(any(c.args[0].startswith("panel/api/inbounds/update/") for c in api.call.call_args_list))

    def test_reconfigure_transit_add_and_remove_cdn_keeps_endpoints_and_rolls_back(self) -> None:
        import shutil
        import sqlite3
        from contextlib import closing
        from setup3ui import ASSETS
        from setup3ui.deploy.role_apply import finish_role
        from setup3ui.deploy.transit import apply_transit, prepare_transit
        from setup3ui.panel.roles import load_role_inputs

        shutil.copytree(ASSETS / "roles", self.root / "roles")
        shutil.copytree(ASSETS / "presets", self.root / "presets")
        self.db.unlink(missing_ok=True)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TABLE settings (key TEXT, value TEXT)")
            db.execute("INSERT INTO settings VALUES ('subEnable', 'true')")
        (self.backup / "x-ui.db").write_bytes(self.db.read_bytes())

        exit_file = self.root / "transit-en1.json"
        exit_file.write_text(
            json.dumps({
                "tag": "transit-en1",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "en1.example.org", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111"}]}]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "en1.example.org"}},
            }),
            encoding="utf-8",
        )
        base = validate_config({
            "role": "transit",
            "https": "caddy",
            "domain": "ru1.example.org",
            "email": "ops@example.org",
            "reality": True,
            "direct_xhttp": True,
            "pinned_exits_enabled": False,
            "install_dir": str(self.root),
            "transit": {"outbound_files": [str(exit_file)]},
        })
        added_backend = {
            "provider": "timeweb",
            "edge": "tw.example.org",
            "origin": "node.ru1.example.org",
            "port": 8080,
            "path": "/media/hls/aabbccdd/index.m3u8",
        }
        with_cdn = validate_config(dict(base) | {"cdn": [added_backend]})
        self.caddyfile.write_text(render_caddy(base), encoding="utf-8")
        self.config.write_text(yaml.safe_dump(base), encoding="utf-8")
        (self.backup / "compose.yml").write_bytes(self.compose_yaml.read_bytes())

        inbounds_state = [
            {"id": 1, "tag": "in-8444-tcp", "remark": base["reality_remark"], "enable": True, "protocol": "vless", "port": 8444, "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}, "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {}}},
            {"id": 2, "tag": "in-8443-xhttp", "remark": base["direct_xhttp_remark"], "enable": True, "protocol": "vless", "port": 8443, "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}, "streamSettings": {"network": "xhttp", "security": "reality", "realitySettings": {}, "xhttpSettings": {"path": "/"}}},
        ]
        xray_template = json.loads((ASSETS / "xray-default.json").read_text(encoding="utf-8"))
        api = self.login.return_value

        def fake_api(endpoint: str, body: dict | None = None, **_kwargs: object) -> object:
            nonlocal xray_template
            if endpoint.startswith("panel/api/hosts/byInbound/"):
                inbound_id = int(endpoint.rsplit("/", 1)[-1])
                if inbound_id == 1:
                    return [{"hosts": ["ru1.example.org"], "port": 443, "remark": "ru1", "security": "same", "isDisabled": False}]
                if inbound_id == 2:
                    return [{"hosts": ["ru1.example.org"], "port": 8443, "remark": "ru1", "security": "same", "isDisabled": False, "muxParams": '{"enabled":false}'}]
                return []
            if endpoint == "panel/api/inbounds/list":
                return inbounds_state
            if endpoint == "panel/api/inbounds/add":
                assert body is not None
                new_id = len(inbounds_state) + 10
                inbounds_state.append(body | {"id": new_id})
                return {"id": new_id}
            if endpoint.startswith("panel/api/inbounds/del/"):
                del_id = int(endpoint.rsplit("/", 1)[-1])
                inbounds_state[:] = [item for item in inbounds_state if item["id"] != del_id]
                return {}
            if endpoint == "panel/api/xray/":
                return {"xraySetting": json.dumps(xray_template), "outboundTestUrl": "https://www.google.com/generate_204"}
            if endpoint == "panel/api/xray/update":
                assert body is not None
                xray_template = json.loads(body["xraySetting"])
                return {}
            if endpoint == "panel/api/setting/all":
                return {"subEnable": True}
            if endpoint == "panel/api/xray/routeTest":
                return {"outboundTag": "blocked"}
            return {}

        api.call.side_effect = fake_api
        with (
            patch("setup3ui.deploy.role_apply.check_xray"),
            patch("setup3ui.deploy.transit.check_xray"),
            patch("setup3ui.deploy.role_apply.verify_running_xray"),
            patch("setup3ui.deploy.transit.verify_running_xray"),
            patch("setup3ui.deploy.transit._wait_for_exit", return_value=True),
            patch("setup3ui.deploy.reconfigure.verify_restored_xray"),
        ):
            initial = prepare_transit(self.root, base, load_role_inputs(base), api, fresh=True)
            role_update = apply_transit(self.root, api, initial)
            finish_role(self.root, base, role_update)
            (self.backup / "Caddyfile").write_text(self.caddyfile.read_text(encoding="utf-8"), encoding="utf-8")
            (self.backup / "config.yml").write_text(self.config.read_text(encoding="utf-8"), encoding="utf-8")
            (self.backup / "role-state.json").write_bytes((self.root / "role-state.json").read_bytes())
            api.call.reset_mock()

            reconfigure.apply_config(self.root, base, with_cdn, {}, interactive=False)
            added_calls = [c.args[1] for c in api.call.call_args_list if c.args[0] == "panel/api/inbounds/add"]
            self.assertEqual(len(added_calls), 1)
            self.assertEqual(added_calls[0]["tag"], "in-8080-xhttp-cdn-timeweb")
            self.assertEqual(added_calls[0]["remark"], "🇪🇺 AUTO 📱 MOBILE (Timeweb)")
            caddy_text = self.caddyfile.read_text(encoding="utf-8")
            self.assertIn("node.ru1.example.org {", caddy_text)
            self.assertIn('Cache-Control "no-store, no-cache"', caddy_text)
            route_rule = next(
                r for r in xray_template["routing"]["rules"] if r.get("ruleTag") == "easy-3x-ui-transit-route"
            )
            self.assertEqual(route_rule["balancerTag"], "proxy")
            self.assertIn("in-8080-xhttp-cdn-timeweb", route_rule["inboundTag"])

            # Existing CDN endpoints on transit cannot be modified in place.
            edited_cdn = validate_config(dict(base) | {"cdn": [added_backend | {"edge": "other.example.org"}]})
            with self.assertRaisesRegex(ValueError, "Keep existing CDN endpoints"):
                reconfigure.apply_config(self.root, with_cdn, edited_cdn, {}, interactive=False)

            # Removing CDN without allow_remove_cdn is still rejected.
            with self.assertRaisesRegex(ValueError, "Keep existing CDN ports"):
                reconfigure.apply_config(self.root, with_cdn, base, {}, interactive=False)

            # Failure during transit CDN removal restores backup cleanly.
            self.fail_first_health_check()
            self.caddyfile.write_text(render_caddy(with_cdn), encoding="utf-8")
            self.config.write_text(yaml.safe_dump(with_cdn), encoding="utf-8")
            saved_role_state = (self.root / "role-state.json").read_bytes()
            (self.backup / "Caddyfile").write_text(self.caddyfile.read_text(encoding="utf-8"), encoding="utf-8")
            (self.backup / "config.yml").write_text(self.config.read_text(encoding="utf-8"), encoding="utf-8")
            (self.backup / "role-state.json").write_bytes(saved_role_state)
            with self.assertRaisesRegex(ValueError, "HTTPS check failed"):
                reconfigure.apply_config(self.root, with_cdn, base, {}, interactive=False, allow_remove_cdn=True)
            self.restore.assert_called_once_with(self.root, self.backup)
            self.assertEqual(yaml.safe_load(self.config.read_text(encoding="utf-8"))["cdn"], with_cdn["cdn"])
            self.assertEqual((self.root / "role-state.json").read_bytes(), saved_role_state)

            # Clean CDN removal deletes inbound, updates Caddyfile, and removes tag from transit rules.
            self.health.side_effect = None
            if not any(item["port"] == 8080 for item in inbounds_state):
                inbounds_state.append(added_calls[0] | {"id": 99})
            reconfigure.apply_config(self.root, with_cdn, base, {}, interactive=False, allow_remove_cdn=True)
            del_calls = [c.args[0] for c in api.call.call_args_list if c.args[0].startswith("panel/api/inbounds/del/")]
            self.assertTrue(any(ep.startswith("panel/api/inbounds/del/") for ep in del_calls))
            self.assertNotIn("node.ru1.example.org {", self.caddyfile.read_text(encoding="utf-8"))
            route_rule_after = next(
                r for r in xray_template["routing"]["rules"] if r.get("ruleTag") == "easy-3x-ui-transit-route"
            )
            self.assertNotIn("in-8080-xhttp-cdn-timeweb", route_rule_after["inboundTag"])

    def test_reconfigure_non_transit_remove_cdn_restarts_xray(self) -> None:
        backend = {
            "provider": "selectel",
            "edge": "sel.example.org",
            "origin": "node.example.org",
            "port": 8080,
            "path": "/media/hls/aabbccdd/index.m3u8",
        }
        with_cdn = validate_config(dict(self.current) | {"cdn": [backend]})
        self.caddyfile.write_text(render_caddy(with_cdn), encoding="utf-8")
        self.config.write_text(yaml.safe_dump(with_cdn), encoding="utf-8")
        api = self.login.return_value
        api.call.side_effect = lambda ep, *_a, **_k: (
            [{"id": 5, "port": 8080, "tag": "in-8080-xhttp-cdn-selectel", "protocol": "vless", "streamSettings": {"network": "xhttp", "security": "none"}}]
            if ep == "panel/api/inbounds/list"
            else {}
        )
        reconfigure.apply_config(self.root, with_cdn, self.current, {}, interactive=False, allow_remove_cdn=True)
        called = [c.args[0] for c in api.call.call_args_list]
        self.assertIn("panel/api/inbounds/del/5", called)
        self.assertIn("panel/api/server/restartXrayService", called)
        self.assertNotIn("node.example.org {", self.caddyfile.read_text(encoding="utf-8"))
