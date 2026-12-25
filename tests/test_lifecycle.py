"""Test lifecycle effects against disposable data and controlled Docker responses."""

import json
from contextlib import ExitStack, redirect_stdout
from io import StringIO
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, call, patch

from setup3ui.config import validate_config
from setup3ui.deploy import lifecycle
from setup3ui.deploy.compose import PANEL_IMAGE, render_compose


class LifecycleTests(TestCase):
    def setUp(self) -> None:
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config = validate_config(
            {"domain": "example.org", "email": "fixture@example.org"}
        )
        self.app = self.root / "app"
        self.app.mkdir()
        self.db = self.app / "db" / "x-ui.db"
        self.db.parent.mkdir()
        self.db.write_bytes(b"existing database")
        self.compose_file = self.app / "compose.yml"
        self.compose_file.write_text(render_compose(self.config), encoding="utf-8")
        (self.app / "logs").mkdir()
        self.backup = self.root / "backup"
        self.backup.mkdir()
        (self.backup / "x-ui.db").write_bytes(self.db.read_bytes())
        self.image = PANEL_IMAGE
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.output = StringIO()
        stack.enter_context(redirect_stdout(self.output))
        self.compose = stack.enter_context(patch.object(lifecycle, "compose"))
        self.docker = stack.enter_context(
            patch.object(
                lifecycle, "docker", return_value=CompletedProcess([], 0, "old")
            )
        )
        self.snapshot = stack.enter_context(
            patch.object(lifecycle, "backup_installation", return_value=self.backup)
        )
        self.health = stack.enter_context(patch.object(lifecycle, "_panel_health"))

    def install_images(self) -> str:
        return json.dumps({"services": {"panel": {"image": self.image}}})

    def test_unchanged_image_keeps_the_panel_running(self) -> None:
        self.compose.side_effect = [
            CompletedProcess([], 0, self.install_images()),
            CompletedProcess([], 0, "container-id"),
        ]
        lifecycle.update(self.app, self.config, "panel")
        self.assertIn("panel is up to date.", self.output.getvalue())
        self.assertEqual(self.compose.call_count, 2)
        self.snapshot.assert_not_called()
        self.health.assert_not_called()

    def test_update_panel_migrates_compose_image_and_rolls_back_on_failure(self) -> None:
        legacy_image = "ghcr.io/mhsanaei/3x-ui:latest"
        old_compose = self.compose_file.read_text(encoding="utf-8").replace(PANEL_IMAGE, legacy_image)
        self.compose_file.write_text(old_compose, encoding="utf-8")
        (self.backup / "compose.yml").write_text(old_compose, encoding="utf-8")
        self.compose.side_effect = [
            CompletedProcess([], 0, json.dumps({"services": {"panel": {"image": legacy_image}}})),
            CompletedProcess([], 0, "container-id"),
            None,
            None,
            None,
        ]
        self.docker.side_effect = [
            CompletedProcess([], 0, "old"),
            CompletedProcess([], 0),
            CompletedProcess([], 0, "new"),
            CompletedProcess([], 0),
        ]
        self.health.side_effect = [ValueError("new panel is unhealthy"), None]
        with self.assertRaisesRegex(ValueError, "new panel is unhealthy"):
            lifecycle.update(self.app, self.config, "panel")
        self.docker.assert_any_call("pull", PANEL_IMAGE)
        self.docker.assert_any_call("image", "tag", "old", legacy_image)
        self.assertEqual(self.compose_file.read_text(encoding="utf-8"), old_compose)

    def test_update_panel_verifies_xray_for_exit_and_transit_roles(self) -> None:
        self.compose.side_effect = [
            CompletedProcess([], 0, self.install_images()),
            CompletedProcess([], 0, "container-id"),
            None,
        ]
        self.docker.side_effect = [
            CompletedProcess([], 0, "old"),
            CompletedProcess([], 0),
            CompletedProcess([], 0, "new"),
        ]
        role_cfg = validate_config(
            {"role": "exit", "domain": "example.org", "email": "fixture@example.org"}
        )
        with patch.object(lifecycle, "verify_restored_xray") as verify_xray:
            lifecycle.update(self.app, role_cfg, "panel")
        verify_xray.assert_called_once_with(self.app, "exit", timeout=120.0)
        self.assertIn("panel updated.", self.output.getvalue())

    def test_bad_updated_panel_restores_previous_image_and_db(self) -> None:
        self.compose.side_effect = [
            CompletedProcess([], 0, self.install_images()),
            CompletedProcess([], 0, "container-id"),
            None,
            None,
            None,
        ]
        self.docker.side_effect = [
            CompletedProcess([], 0, "old"),
            CompletedProcess([], 0),
            CompletedProcess([], 0, "new"),
            CompletedProcess([], 0),
        ]
        self.db.write_bytes(b"broken after migration")
        self.db.with_name("x-ui.db-wal").touch()
        self.health.side_effect = [ValueError("new panel is unhealthy"), None]
        with self.assertRaisesRegex(ValueError, "new panel is unhealthy"):
            lifecycle.update(self.app, self.config, "panel")
        self.snapshot.assert_called_once_with(self.app)
        self.docker.assert_any_call("image", "tag", "old", self.image)
        self.assertEqual(self.db.read_bytes(), b"existing database")
        self.assertFalse(self.db.with_name("x-ui.db-wal").exists())
        self.assertEqual(
            self.compose.call_args_list[-2:],
            [
                call(self.app, "stop", "panel"),
                call(self.app, "up", "-d", "--no-deps", "--force-recreate", "panel"),
            ],
        )

    def test_bad_caddy_update_restores_previous_image(self) -> None:
        image = "setup-3x-ui-caddy:legacy"
        services = {"services": {"caddy": {"image": image}}}
        self.compose.side_effect = [
            CompletedProcess([], 0, json.dumps(services)),
            CompletedProcess([], 0, "container-id"),
            None,
            None,
            None,
        ]
        self.docker.side_effect = [
            CompletedProcess([], 0, "old"),
            CompletedProcess([], 0, "updated"),
            CompletedProcess([], 0),
        ]
        self.health.side_effect = [ValueError("Caddy did not start"), None]
        with (
            patch.object(lifecycle, "prepare_caddy_image") as prepare,
            self.assertRaisesRegex(ValueError, "Caddy did not start"),
        ):
            lifecycle.update(self.app, self.config | {"https": "caddy"}, "caddy")
        prepare.assert_called_once_with(image, refresh=True)
        self.snapshot.assert_not_called()
        self.docker.assert_any_call("image", "tag", "old", image)
        self.assertEqual(
            self.compose.call_args,
            call(self.app, "up", "-d", "--no-deps", "--force-recreate", "caddy"),
        )

    def test_reset_rolls_back_database_when_new_db_is_unhealthy(self) -> None:
        auth = {"admin_username": "fixture", "admin_password": "fixture-password"}

        def initialize(
            directory: Path, image: str, username: str, password: str
        ) -> str:
            self.db.write_bytes(b"fresh database")
            return "fake-token"

        self.health.side_effect = [ValueError("panel is unhealthy"), None]
        with (
            patch.object(
                lifecycle, "initialize_database", side_effect=initialize
            ) as bootstrap,
            patch.object(
                lifecycle,
                "configure_panel_tls",
                return_value=("panel", "subscription", None),
            ),
            self.assertRaisesRegex(ValueError, "panel is unhealthy"),
        ):
            lifecycle.reset(self.app, self.config, auth, interactive=False)
        self.snapshot.assert_called_once_with(self.app)
        bootstrap.assert_called_once_with(
            self.app, self.image, "fixture", "fixture-password"
        )
        self.assertEqual(self.db.read_bytes(), b"existing database")
        self.assertFalse(list(self.app.glob(".reset-*")))
        self.assertNotIn("fake-token", self.output.getvalue())

    def test_uninstall_keeps_data_by_default_and_purge_keeps_unrelated_files(
        self,
    ) -> None:
        uninstall_config = self.app / "config.yml"
        uninstall_config.touch()
        guard_state = self.app / lifecycle.STATE_DIRECTORY
        guard_state.mkdir()
        unrelated = self.app / "keep.txt"
        unrelated.touch()
        with patch.object(lifecycle, "UNIT_DIR", self.root):
            lifecycle.uninstall(self.app, purge=False)
            self.assertTrue(self.db.is_file())
            self.assertTrue(self.compose_file.is_file())
            self.assertTrue(guard_state.is_dir())
            lifecycle.uninstall(self.app, purge=True)
        self.assertFalse(self.db.exists())
        self.assertFalse(uninstall_config.exists())
        self.assertFalse(guard_state.exists())
        self.assertTrue(unrelated.is_file())
        self.assertIn("Other files remain", self.output.getvalue())
        self.assertEqual(
            self.compose.call_args_list,
            [call(self.app, "down"), call(self.app, "down")],
        )

    def test_remove_and_replace_panel_node_sync_config_and_rollback(self) -> None:
        import yaml

        panel_cfg = {
            "role": "panel",
            "https": "caddy",
            "domain": "example.org",
            "panel_domain": "master.example.org",
            "subscription_domain": "gateway.example.org",
            "email": "ops@example.org",
            "panel_nodes": [{"name": "RU1", "url": "https://old.example.org/", "token_file": "/root/ru1.token", "inbounds": ["all"], "allow_private_address": False}],
            "subscription_hosts": [{"node": "RU1", "address": "ru1.example.org", "tcp_port": 443, "tcp_inbound_port": 8444, "xhttp_port": 8443}],
        }
        (self.app / "config.yml").write_text(yaml.safe_dump(panel_cfg, sort_keys=False), encoding="utf-8")
        api = Mock()

        with self.assertRaisesRegex(ValueError, "role: panel"):
            lifecycle.remove_panel_node(self.app, {"role": "transit"}, api, "RU1", interactive=False, confirmed=True)

        with patch.object(lifecycle, "prepare_node_remove", return_value=Mock(name="RU1", node_id=1, guid="g1", inbound_tags=("tcp",))) as prep:
            prep.return_value.name = "RU1"
            with self.assertRaisesRegex(ValueError, "--yes"):
                lifecycle.remove_panel_node(self.app, panel_cfg, api, "RU1", interactive=False, confirmed=False)
            with patch("builtins.input", return_value="n"):
                lifecycle.remove_panel_node(self.app, panel_cfg, api, "RU1", interactive=True, confirmed=False)
            self.assertIn("cancelled", self.output.getvalue())

            def do_remove(_api, _removal, *, before_write=None):
                if before_write:
                    before_write()

            with patch.object(lifecycle, "apply_node_remove", side_effect=do_remove):
                lifecycle.remove_panel_node(self.app, panel_cfg, api, "RU1", interactive=False, confirmed=True)
            updated = yaml.safe_load((self.app / "config.yml").read_text(encoding="utf-8"))
            self.assertEqual(updated["panel_nodes"], [])
            self.assertIn("subscription_hosts", self.output.getvalue())

        new_opt = {"name": "RU1", "url": "https://new.example.org/", "token_file": "/root/ru1.token", "inbounds": ["all"], "allow_private_address": False}
        repl = Mock(in_place=False)
        repl.name = "RU1"
        with patch.object(lifecycle, "prepare_node_replace", return_value=repl):
            def fail_midway(_api, _repl, *, before_write=None, config=None):
                if before_write:
                    before_write()
                self.db.write_bytes(b"corrupted")
                raise ValueError("boom")

            with (
                patch.object(lifecycle, "apply_node_replace", side_effect=fail_midway),
                patch.object(lifecycle, "restore_snapshot", side_effect=lambda d, b: self.db.write_bytes(b"existing database")) as rest,
                self.assertRaisesRegex(ValueError, "boom"),
            ):
                lifecycle.replace_panel_node(self.app, panel_cfg, api, new_opt, interactive=False, confirmed=True)
            rest.assert_called_once()
            self.assertEqual(self.db.read_bytes(), b"existing database")
            self.assertIn("Previous installation restored", self.output.getvalue())

            def succeed(_api, _repl, *, before_write=None, config=None):
                if before_write:
                    before_write()

            with patch.object(lifecycle, "apply_node_replace", side_effect=succeed):
                lifecycle.replace_panel_node(self.app, panel_cfg, api, new_opt, interactive=False, confirmed=True)
            updated = yaml.safe_load((self.app / "config.yml").read_text(encoding="utf-8"))
            self.assertEqual(updated["panel_nodes"][0]["url"], "https://new.example.org/")

            with self.assertRaisesRegex(ValueError, "role: panel"):
                lifecycle.replace_panel_node(self.app, {"role": "exit"}, api, new_opt, interactive=False, confirmed=True)
            with self.assertRaisesRegex(ValueError, "--yes"):
                lifecycle.replace_panel_node(self.app, panel_cfg, api, new_opt, interactive=False, confirmed=False)
            with patch("builtins.input", return_value="n"):
                lifecycle.replace_panel_node(self.app, panel_cfg, api, new_opt, interactive=True, confirmed=False)
            self.assertIn("Node replacement cancelled", self.output.getvalue())

            with (
                patch.object(lifecycle, "apply_node_replace", side_effect=fail_midway),
                patch.object(lifecycle, "restore_snapshot", side_effect=OSError("disk full")),
                self.assertRaisesRegex(ValueError, "Could not roll back.*disk full"),
            ):
                lifecycle.replace_panel_node(self.app, panel_cfg, api, new_opt, interactive=False, confirmed=True)

            # In-place replacement runs without --yes even non-interactively; absent panel_nodes leaves config.yml untouched.
            repl_in_place = Mock(in_place=True)
            repl_in_place.name = "OTHER"
            with (
                patch.object(lifecycle, "prepare_node_replace", return_value=repl_in_place),
                patch.object(lifecycle, "apply_node_replace") as apply_in_place,
            ):
                lifecycle.replace_panel_node(self.app, panel_cfg, api, new_opt, interactive=False, confirmed=False)
            apply_in_place.assert_called_once()
