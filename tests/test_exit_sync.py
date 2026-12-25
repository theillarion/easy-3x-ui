"""Tests for F-007: exit add/list/remove CLI, remote fetch, port preservation, and removal."""

import json
from contextlib import nullcontext, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import MagicMock, patch

from setup3ui import ASSETS, cli
from setup3ui.config import validate_config
from setup3ui.deploy import reconfigure
from setup3ui.panel import exit_sync


class ExitSyncTests(TestCase):
    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def _sample_inbounds(self, *, with_warp: bool = True) -> list[dict]:
        clients = [{"id": "11111111-1111-1111-1111-111111111111", "email": "transit-en3", "flow": "xtls-rprx-vision"}]
        if with_warp:
            clients.append({"id": "22222222-2222-2222-2222-222222222222", "email": "warp-en3", "flow": "xtls-rprx-vision"})
        return [{
            "id": 1,
            "tag": "in-8444-tcp",
            "port": 8444,
            "protocol": "vless",
            "settings": json.dumps({"clients": clients}),
            "streamSettings": json.dumps({
                "network": "tcp",
                "security": "reality",
                "externalProxy": [{"dest": "en3.example.org", "port": 443}],
                "realitySettings": {
                    "serverNames": ["www.cloudflare.com"],
                    "shortIds": ["abcd1234"],
                    "settings": {"publicKey": "pub-key-123", "fingerprint": "chrome"},
                },
            }),
        }]

    def test_validate_exit_url_checks_scheme_and_public_ip(self) -> None:
        with patch.object(exit_sync.socket, "getaddrinfo", return_value=[(0, 0, 0, "", ("8.8.8.8", 443))]):
            self.assertEqual(
                exit_sync.validate_exit_url("https://master.en3.example.org/p"),
                "https://master.en3.example.org:443/p/",
            )
        with (
            patch.object(exit_sync.socket, "getaddrinfo", return_value=[(0, 0, 0, "", ("127.0.0.1", 443))]),
            self.assertRaisesRegex(ValueError, "non-public address"),
        ):
            exit_sync.validate_exit_url("https://master.en3.example.org/p/")
        self.assertEqual(
            exit_sync.validate_exit_url("https://[2001:db8::1]:8443/p", allow_private_address=True),
            "https://[2001:db8::1]:8443/p/",
        )
        with self.assertRaisesRegex(ValueError, "HTTPS panel URL"):
            exit_sync.validate_exit_url("http://en3.example.org/")

    def test_exit_fingerprint_for_both_routes(self) -> None:
        for value, expected in ((None, "firefox"), ("", "firefox"), ("chrome", "chrome")):
            with self.subTest(value=value):
                entries = self._sample_inbounds()
                stream = json.loads(entries[0]["streamSettings"])
                settings = stream["realitySettings"]["settings"]
                if value is None:
                    del settings["fingerprint"]
                else:
                    settings["fingerprint"] = value
                entries[0]["streamSettings"] = json.dumps(stream)
                _, transit, warp = exit_sync.extract_exit_outbounds(entries, fallback_host="master.en3.example.org")
                assert warp is not None
                for outbound in (transit, warp):
                    self.assertEqual(outbound["streamSettings"]["realitySettings"]["fingerprint"], expected)

    def test_extract_write_list_and_resolve_exits(self) -> None:
        slug, transit_ob, warp_ob = exit_sync.extract_exit_outbounds(
            self._sample_inbounds(with_warp=True), fallback_host="master.en3.example.org",
        )
        self.assertEqual(slug, "en3")
        self.assertEqual(transit_ob["tag"], "transit-en3")
        self.assertEqual(transit_ob["settings"]["address"], "en3.example.org")
        self.assertNotIn("vnext", transit_ob["settings"])
        self.assertIsNotNone(warp_ob)
        assert warp_ob is not None
        self.assertEqual(warp_ob["tag"], "warp-en3")

        t_path, w_path = exit_sync.write_exit_outbounds(self.root / "outbounds", transit_ob, warp_ob)
        self.assertEqual(t_path.stat().st_mode & 0o777, 0o600)
        self.assertIsNotNone(w_path)
        assert w_path is not None
        self.assertEqual(w_path.stat().st_mode & 0o777, 0o600)

        cfg = validate_config({
            "role": "transit",
            "domain": "ru1.example.org",
            "email": "ops@example.org",
            "transit": {"outbound_files": [str(t_path)], "warp_outbound_files": [str(w_path)]},
        })
        exits = exit_sync.list_transit_exits(cfg)
        self.assertEqual(len(exits), 1)
        self.assertEqual(exits[0]["slug"], "en3")
        self.assertEqual(exits[0]["warp_tag"], "warp-en3")
        self.assertEqual(exit_sync.resolve_exit_target(cfg, "en3")["outbound_file"], str(t_path))
        self.assertEqual(exit_sync.resolve_exit_target(cfg, "en3.example.org")["slug"], "en3")
        self.assertEqual(exit_sync.resolve_exit_target(cfg, "transit-en3")["slug"], "en3")
        with self.assertRaisesRegex(ValueError, "is not configured"):
            exit_sync.resolve_exit_target(cfg, "missing")

        with self.assertRaisesRegex(ValueError, "no transit service client"):
            exit_sync.extract_exit_outbounds(
                [{
                    "tag": "in-8444-tcp",
                    "port": 8444,
                    "protocol": "vless",
                    "settings": json.dumps({"clients": []}),
                    "streamSettings": json.dumps({
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {"serverNames": ["a.com"], "settings": {"publicKey": "k"}},
                    }),
                }],
                fallback_host="master.en3.example.org",
            )

    def test_fetch_with_login_and_2fa_modes(self) -> None:
        sample = self._sample_inbounds(with_warp=False)
        with patch.object(
            exit_sync,
            "_remote_session_request",
            side_effect=[
                ({"success": True, "obj": "csrf-before"}, MagicMock()),
                ({"success": True, "obj": True}, MagicMock()),
                ({"success": True, "obj": None}, MagicMock()),
                ({"success": True, "obj": sample}, MagicMock()),
            ],
        ) as req:
            items = exit_sync.fetch_exit_inbounds_with_login(
                "https://master.en3.example.org:443/p/",
                "admin",
                "secret",
                prompt_2fa=lambda: "123456",
            )
            self.assertEqual(len(items), 1)
            self.assertEqual(req.call_args_list[2].args[4]["twoFactorCode"], "123456")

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
            exit_sync.fetch_exit_inbounds_with_login(
                "https://master.en3.example.org:443/p/",
                "admin",
                "secret",
                prompt_2fa=None,
            )

    def test_preserve_and_allocate_pinned_ports_without_shifting(self) -> None:
        out_dir = self.root / "outbounds"
        files = []
        for idx, name in enumerate(("en1", "en2", "en3"), 1):
            p = out_dir / f"transit-{name}.json"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(
                json.dumps({
                    "tag": f"transit-{name}",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": f"{name}.example.org", "port": 443, "users": [{"id": f"00000000-0000-0000-0000-00000000000{idx}"}]}]},
                    "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "a.com"}},
                }),
                encoding="utf-8",
            )
            files.append(str(p))

        current = validate_config({
            "role": "transit",
            "domain": "ru1.example.org",
            "email": "ops@example.org",
            "transit": {"outbound_files": files[:2]},
        })
        # Remove en1, keep en2 -> en2 must retain 8452/8453/9446 instead of shifting to 8450/8451/9445.
        after_remove = exit_sync.preserve_pinned_ports(
            current,
            {
                "role": "transit",
                "domain": "ru1.example.org",
                "email": "ops@example.org",
                "pinned_exits_enabled": True,
                "transit": {"outbound_files": [files[1]]},
            },
        )
        cfg_removed = validate_config(after_remove)
        self.assertEqual(cfg_removed["pinned_exits"][0]["tcp_backend_port"], 8452)
        self.assertEqual(cfg_removed["pinned_exits"][0]["xhttp_backend_port"], 8453)
        self.assertEqual(cfg_removed["pinned_exits"][0]["local_target_port"], 9451)

        # Adding en3 after en2 (with en1 slot 8450 free) allocates 8450/8451/9445 without colliding with en2.
        after_add = exit_sync.allocate_pinned_ports(
            cfg_removed,
            {
                "role": "transit",
                "domain": "ru1.example.org",
                "email": "ops@example.org",
                "reality": True,
                "direct_xhttp": True,
                "pinned_exits_enabled": True,
                "transit": {"outbound_files": [files[1], files[2]]},
            },
            "transit-en3",
        )
        by_exit = {item["exit"]: item for item in after_add["pinned_exits"]}
        self.assertEqual(by_exit["transit-en2"]["tcp_backend_port"], 8452)
        self.assertEqual(by_exit["transit-en3"]["tcp_backend_port"], 8450)

    def test_cli_exit_list_add_and_remove(self) -> None:
        install_dir = self.root / "app"
        install_dir.mkdir()
        (install_dir / "roles").symlink_to(ASSETS / "roles")
        (install_dir / "presets").symlink_to(ASSETS / "presets")
        out_dir = install_dir / "outbounds"
        out_dir.mkdir()
        en1_path = out_dir / "transit-en1.json"
        en1_path.write_text(
            json.dumps({
                "tag": "transit-en1",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "en1.example.org", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111"}]}]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "a.com"}},
            }),
            encoding="utf-8",
        )
        cfg = validate_config({
            "role": "transit",
            "install_dir": str(install_dir),
            "domain": "ru1.example.org",
            "email": "ops@example.org",
            "transit": {"outbound_files": [str(en1_path)]},
        })
        (install_dir / "config.yml").write_text("role: transit\n", encoding="utf-8")

        buf = StringIO()
        with (
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=install_dir),
            patch.object(cli, "read_config", return_value=cfg),
            redirect_stdout(buf),
        ):
            cli.main(["exit", "list", "--install-dir", str(install_dir)])
        self.assertIn("en1 | en1.example.org | direct | tcp=8450, xhttp=8451", buf.getvalue())

        tok = self.root / "en3.token"
        tok.write_text("tok123\n", encoding="utf-8")
        tok.chmod(0o600)
        with (
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=install_dir),
            patch.object(cli, "read_config", return_value=cfg),
            patch("setup3ui.panel.exit_sync.socket.getaddrinfo", return_value=[(0, 0, 0, "", ("8.8.8.8", 443))]),
            patch("setup3ui.panel.exit_sync.fetch_exit_inbounds_with_token", return_value=self._sample_inbounds(with_warp=True)),
            patch("setup3ui.deploy.reconfigure.apply_config") as apply_mock,
        ):
            cli.main([
                "exit", "add", "--url", "https://master.en3.example.org/p/",
                "--token-file", str(tok), "--install-dir", str(install_dir), "--non-interactive",
            ])
        desired_add = apply_mock.call_args.args[2]
        self.assertIn(str(out_dir / "transit-en3.json"), desired_add["transit"]["outbound_files"])
        self.assertIn(str(out_dir / "warp-en3.json"), desired_add["transit"]["warp_outbound_files"])

        with (
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=install_dir),
            patch.object(cli, "read_config", return_value=cfg),
            patch("setup3ui.deploy.reconfigure.apply_config") as remove_mock,
        ):
            cli.main([
                "exit", "remove", "--name", "en1", "--yes", "--install-dir", str(install_dir), "--non-interactive",
            ])
        self.assertTrue(remove_mock.call_args.kwargs["allow_remove_pinned"])
        self.assertEqual(remove_mock.call_args.args[2]["transit"]["outbound_files"], [])
        self.assertTrue(remove_mock.call_args.args[2]["transit"]["allow_pending_exits"])
        self.assertFalse(en1_path.exists())

    def test_reconfigure_deletes_removed_pinned_and_warp_inbounds(self) -> None:
        out_dir = self.root / "outbounds"
        out_dir.mkdir()
        en1_path = out_dir / "transit-en1.json"
        en1_path.write_text(
            json.dumps({
                "tag": "transit-en1",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "en1.example.org", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111"}]}]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "a.com"}},
            }),
            encoding="utf-8",
        )
        warp_path = out_dir / "warp-en1.json"
        warp_path.write_text(
            json.dumps({
                "tag": "warp-en1",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "en1.example.org", "port": 443, "users": [{"id": "22222222-2222-2222-2222-222222222222"}]}]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "a.com"}},
            }),
            encoding="utf-8",
        )
        current = validate_config({
            "role": "transit",
            "install_dir": str(self.root),
            "domain": "ru1.example.org",
            "email": "ops@example.org",
            "transit": {"outbound_files": [str(en1_path)], "warp_outbound_files": [str(warp_path)]},
        })
        desired = validate_config({
            "role": "transit",
            "install_dir": str(self.root),
            "domain": "ru1.example.org",
            "email": "ops@example.org",
            "warp_inbound": False,
            "transit": {"outbound_files": [], "allow_pending_exits": True},
        })
        (self.root / "caddy-config").mkdir()
        (self.root / "caddy-config" / "Caddyfile").write_text("# old", encoding="utf-8")
        (self.root / "compose.yml").write_text("services:\n  panel:\n    image: fixture\n", encoding="utf-8")
        api = MagicMock()
        with (
            patch.object(reconfigure, "tcp_listeners", return_value=[]),
            patch.object(reconfigure, "_login", return_value=api),
            patch.object(
                reconfigure,
                "read_inbounds",
                side_effect=[
                    [
                        {"id": 1, "port": 8444, "tag": "in-8444-tcp", "protocol": "vless", "enable": True, "remark": "🇪🇺 AUTO сервер", "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"settings": {}}}},
                        {"id": 2, "port": 8446, "listen": "127.0.0.1", "tag": "in-8446-xhttp", "protocol": "vless", "enable": True, "remark": "🇪🇺 AUTO FAILBACK сервер", "streamSettings": {"network": "xhttp", "security": "reality", "xhttpSettings": {"path": "/"}, "realitySettings": {"settings": {}}}},
                        {"id": 3, "port": 8445, "tag": "in-8445-tcp-warp", "protocol": "vless", "enable": True, "remark": "WARP", "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"settings": {}}}},
                        {"id": 4, "port": 8450, "tag": "in-8450-tcp-en1", "protocol": "vless", "enable": True, "remark": "T", "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"settings": {}}}},
                        {"id": 5, "port": 8451, "tag": "in-8451-xhttp-en1", "protocol": "vless", "enable": False, "remark": "TF", "streamSettings": {"network": "xhttp", "security": "reality", "xhttpSettings": {"path": "/"}, "realitySettings": {"settings": {}}}},
                    ],
                    [
                        {"id": 1, "port": 8444, "tag": "in-8444-tcp", "protocol": "vless", "enable": True, "remark": "🇪🇺 AUTO сервер", "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"settings": {}}}},
                        {"id": 2, "port": 8446, "listen": "127.0.0.1", "tag": "in-8446-xhttp", "protocol": "vless", "enable": True, "remark": "🇪🇺 AUTO FAILBACK сервер", "streamSettings": {"network": "xhttp", "security": "reality", "xhttpSettings": {"path": "/"}, "realitySettings": {"settings": {}}}},
                    ],
                ],
            ),
            patch.object(reconfigure, "prepare_host", return_value=None),
            patch.object(reconfigure, "tcp_listeners", return_value=[]),
            patch.object(reconfigure, "check_dns"),
            patch.object(reconfigure, "backup_installation", return_value=self.root / "backup"),
            patch.object(reconfigure, "compose"),
            patch.object(reconfigure, "prepare_transit", return_value=MagicMock(transition="active->blocked", update=MagicMock(changes_settings=True))),
            patch.object(reconfigure, "apply_transit"),
            patch.object(reconfigure, "finish_role"),
            patch.object(reconfigure, "_panel_health"),
            patch("setup3ui.deploy.reconfigure.check_xray"),
        ):
            reconfigure.apply_config(self.root, current, desired, {}, interactive=False, allow_remove_pinned=True)
        deleted_calls = [c.args[0] for c in api.call.call_args_list if c.args[0].startswith("panel/api/inbounds/del/")]
        self.assertEqual(set(deleted_calls), {"panel/api/inbounds/del/4", "panel/api/inbounds/del/5", "panel/api/inbounds/del/3"})

    def test_exit_sync_interactive_auth_remote_session_and_cli_branches(self) -> None:
        # _remote_session_request: HTTP 200 + Set-Cookie, HTTP != 200, success=False
        conn = MagicMock()
        resp_ok = MagicMock(status=200)
        resp_ok.__enter__ = lambda s: s
        resp_ok.__exit__ = lambda *_a: None
        resp_ok.read.return_value = json.dumps({"success": True, "obj": []}).encode()
        resp_ok.getheaders.return_value = [("Set-Cookie", "3x-ui=abc; Path=/")]
        conn.getresponse.return_value = resp_ok
        env, cookies = exit_sync._remote_session_request(conn, "POST", "/login", exit_sync.SimpleCookie(), {"a": "1"})
        self.assertTrue(env["success"])
        self.assertIn("3x-ui", cookies)

        resp_500 = MagicMock(status=500)
        resp_500.__enter__ = lambda s: s
        resp_500.__exit__ = lambda *_a: None
        conn.getresponse.return_value = resp_500
        with self.assertRaisesRegex(ValueError, "HTTP 500"):
            exit_sync._remote_session_request(conn, "GET", "/list", cookies)

        resp_rej = MagicMock(status=200)
        resp_rej.__enter__ = lambda s: s
        resp_rej.__exit__ = lambda *_a: None
        resp_rej.read.return_value = json.dumps({"success": False, "msg": "bad auth"}).encode()
        resp_rej.getheaders.return_value = []
        conn.getresponse.return_value = resp_rej
        with self.assertRaisesRegex(ValueError, "bad auth"):
            exit_sync._remote_session_request(conn, "GET", "/list", cookies)

        # fetch_exit_inbounds_with_token
        with patch.object(exit_sync, "_remote_call", return_value=self._sample_inbounds()):
            self.assertEqual(len(exit_sync.fetch_exit_inbounds_with_token("https://e.example.org/", "tok")), 1)
        with patch.object(exit_sync, "_remote_call", return_value="bad"), self.assertRaisesRegex(ValueError, "inbounds"):
            exit_sync.fetch_exit_inbounds_with_token("https://e.example.org/", "tok")

        # _find_exit_tcp_inbound fallback by port 8444, single tcp, and errors
        by_port = exit_sync._find_exit_tcp_inbound([
            {"tag": "custom", "port": 8444, "protocol": "vless", "streamSettings": {"network": "tcp", "security": "reality"}},
        ])
        self.assertEqual(by_port["tag"], "custom")
        single = exit_sync._find_exit_tcp_inbound([
            {"tag": "custom2", "port": 9444, "protocol": "vless", "streamSettings": {"network": "raw", "security": "reality"}},
        ])
        self.assertEqual(single["tag"], "custom2")
        with self.assertRaisesRegex(ValueError, "Could not find a TCP REALITY"):
            exit_sync._find_exit_tcp_inbound([])

        # extract_exit_outbounds error branches and legacy ru1-transit fallback
        bad_stream = {"tag": "in-8444-tcp", "port": 8444, "protocol": "vless", "settings": "{}", "streamSettings": {"network": "tcp", "security": "reality"}}
        with self.assertRaisesRegex(ValueError, "realitySettings"):
            exit_sync.extract_exit_outbounds([bad_stream], fallback_host="master.en3.example.org")
        with self.assertRaisesRegex(ValueError, "publicKey"):
            exit_sync.extract_exit_outbounds(
                [bad_stream | {"streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"settings": {}}}}],
                fallback_host="master.en3.example.org",
            )
        with self.assertRaisesRegex(ValueError, "serverNames"):
            exit_sync.extract_exit_outbounds(
                [bad_stream | {"streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"settings": {"publicKey": "k"}}}}],
                fallback_host="master.en3.example.org",
            )
        slug, t_ob, w_ob = exit_sync.extract_exit_outbounds(
            [{
                "tag": "in-8444-tcp",
                "port": 8444,
                "protocol": "vless",
                "settings": {"clients": [{"id": "11111111-1111-1111-1111-111111111111", "email": "ru1-transit"}]},
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {"serverNames": ["a.com"], "settings": {"publicKey": "k"}},
                },
            }],
            fallback_host="master.en4.example.org",
        )
        self.assertEqual(slug, "en4")
        self.assertEqual(t_ob["settings"]["address"], "en4.example.org")
        self.assertNotIn("vnext", t_ob["settings"])
        self.assertIsNone(w_ob)

        # fetch_exit_outbounds_interactive: token_file+auth_file error, non-interactive error, interactive token, interactive login
        tok = self.root / "t.token"
        tok.write_text("t\n", encoding="utf-8")
        auth = self.root / "a.yml"
        auth.write_text("admin_username: u\nadmin_password: p\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "not both"):
            exit_sync.fetch_exit_outbounds_interactive(
                "https://master.en3.example.org/",
                token_file=tok, auth_file=auth, read_token_fn=lambda p: "t", read_yaml_fn=lambda p: {}, interactive=False,
            )
        with self.assertRaisesRegex(ValueError, "non-interactively"):
            exit_sync.fetch_exit_outbounds_interactive(
                "https://master.en3.example.org/",
                read_token_fn=lambda p: "t", read_yaml_fn=lambda p: {}, interactive=False,
            )
        with (
            patch.object(exit_sync, "fetch_exit_inbounds_with_login", return_value=self._sample_inbounds()),
        ):
            s, _, _ = exit_sync.fetch_exit_outbounds_interactive(
                "https://master.en3.example.org/",
                auth_file=auth,
                read_token_fn=lambda p: "t",
                read_yaml_fn=lambda p: {"admin_username": "u", "admin_password": "p"},
                interactive=True,
            )
            self.assertEqual(s, "en3")
        with (
            patch.object(exit_sync.getpass, "getpass", return_value="tok-1"),
            patch.object(exit_sync, "fetch_exit_inbounds_with_token", return_value=self._sample_inbounds()),
        ):
            s, _, _ = exit_sync.fetch_exit_outbounds_interactive(
                "https://master.en3.example.org/",
                read_token_fn=lambda p: "t", read_yaml_fn=lambda p: {}, interactive=True,
            )
            self.assertEqual(s, "en3")
        with (
            patch.object(exit_sync.getpass, "getpass", side_effect=["", "pwd"]),
            patch("builtins.input", return_value="usr"),
            patch.object(exit_sync, "fetch_exit_inbounds_with_login", return_value=self._sample_inbounds()),
        ):
            s, _, _ = exit_sync.fetch_exit_outbounds_interactive(
                "https://master.en3.example.org/",
                read_token_fn=lambda p: "t", read_yaml_fn=lambda p: {}, interactive=True,
            )
            self.assertEqual(s, "en3")

        # CLI exit list --json / empty / exit remove interactive number + cancel
        install_dir = self.root / "cli_app"
        install_dir.mkdir()
        (install_dir / "roles").symlink_to(ASSETS / "roles")
        (install_dir / "presets").symlink_to(ASSETS / "presets")
        (install_dir / "config.yml").write_text("role: transit\n", encoding="utf-8")
        empty_cfg = validate_config({
            "role": "transit",
            "install_dir": str(install_dir),
            "domain": "ru1.example.org",
            "email": "ops@example.org",
            "transit": {"outbound_files": [], "allow_pending_exits": True},
        })
        out = StringIO()
        with (
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=install_dir),
            patch.object(cli, "read_config", return_value=empty_cfg),
            redirect_stdout(out),
        ):
            cli.main(["exit", "list", "--install-dir", str(install_dir)])
            cli.main(["exit", "list", "--json", "--install-dir", str(install_dir)])
        self.assertIn("No exit nodes configured.", out.getvalue())

        en1_path = install_dir / "outbounds" / "transit-en1.json"
        en1_path.parent.mkdir()
        en1_path.write_text(
            json.dumps({
                "tag": "transit-en1",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "en1.example.org", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111"}]}]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "a.com"}},
            }),
            encoding="utf-8",
        )
        one_cfg = validate_config({
            "role": "transit",
            "install_dir": str(install_dir),
            "domain": "ru1.example.org",
            "email": "ops@example.org",
            "transit": {"outbound_files": [str(en1_path)]},
        })
        cancel_out = StringIO()
        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=True),
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=install_dir),
            patch.object(cli, "read_config", return_value=one_cfg),
            patch("builtins.input", side_effect=["1", "n"]),
            redirect_stdout(cancel_out),
        ):
            cli.main(["exit", "remove", "--install-dir", str(install_dir)])
        self.assertIn("Exit removal cancelled.", cancel_out.getvalue())

    def test_verify_transit_inbounds_exclude_tags(self) -> None:
        from setup3ui.panel.inbounds import verify_transit_inbounds

        inbounds = [
            {"id": 1, "tag": "in-8444-tcp", "enable": True, "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}},
            {"id": 2, "tag": "in-8450-tcp-en1", "enable": True, "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}},
            {"id": 3, "tag": "in-8451-xhttp-en1", "enable": False, "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}},
        ]
        tags = verify_transit_inbounds(
            inbounds,
            ["in-8444-tcp", "in-8450-tcp-en1", "in-8451-xhttp-en1"],
            exclude_tags={"in-8450-tcp-en1", "in-8451-xhttp-en1"},
        )
        self.assertEqual(tags, ["in-8444-tcp"])

    def test_apply_config_exit_remove_runs_real_prepare_and_apply_transit_without_scope_error(self) -> None:
        import shutil
        import sqlite3
        import yaml
        from contextlib import closing
        from copy import deepcopy
        from setup3ui.deploy import role_apply, transit as transit_mod

        (self.root / "caddy-config").mkdir()
        (self.root / "db").mkdir()
        with closing(sqlite3.connect(self.root / "db" / "x-ui.db")) as db:
            db.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY, key TEXT, value TEXT)")
            db.execute("INSERT INTO settings (key, value) VALUES ('webBasePath', '/')")
            db.commit()
        (self.root / "compose.yml").write_text(yaml.safe_dump({"services": {"panel": {"image": "x-ui"}}}), encoding="utf-8")
        shutil.copytree(ASSETS / "roles", self.root / "roles")
        shutil.copytree(ASSETS / "presets", self.root / "presets")
        ob_dir = self.root / "outbounds"
        ob_dir.mkdir()
        en1 = ob_dir / "transit-en1.json"
        en2 = ob_dir / "transit-en2.json"
        for p, tag, addr in ((en1, "transit-en1", "en1.example.org"), (en2, "transit-en2", "en2.example.org")):
            p.write_text(json.dumps({
                "tag": tag, "protocol": "vless",
                "settings": {"vnext": [{"address": addr, "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111"}]}]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "a.com"}},
            }), encoding="utf-8")

        base = {
            "role": "transit",
            "install_dir": str(self.root),
            "domain": "ru1.example.org",
            "email": "ops@example.org",
            "reality": True,
            "direct_xhttp": True,
            "direct_xhttp_path": "/sub-path",
            "direct_xhttp_tag": "in-8446-xhttp",
            "reality_sni": ["www.example.org"],
            "reality_target": "www.example.org:443",
            "reality_tag": "in-8444-tcp",
            "nftguard": {"enabled": False},
        }
        current = validate_config(base | {
            "transit": {"outbound_files": [str(en1), str(en2)]},
            "pinned_exits": [
                {"exit": "transit-en1", "slug": "en1", "tcp_backend_port": 8450, "xhttp_backend_port": 8451, "local_target_port": 9450},
                {"exit": "transit-en2", "slug": "en2", "tcp_backend_port": 8452, "xhttp_backend_port": 8453, "local_target_port": 9451},
            ],
        })
        desired_one = validate_config(base | {
            "transit": {"outbound_files": [str(en1)]},
            "pinned_exits": [
                {"exit": "transit-en1", "slug": "en1", "tcp_backend_port": 8450, "xhttp_backend_port": 8451, "local_target_port": 9450},
            ],
        })
        (self.root / "caddy-config" / "Caddyfile").write_bytes(reconfigure.render_caddy(current).encode())

        sniff = {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": False}
        live_inbounds = [
            {"id": 1, "port": 8444, "listen": "127.0.0.1", "tag": "in-8444-tcp", "protocol": "vless", "enable": True, "remark": "AUTO", "sniffing": sniff, "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"settings": {}}, "externalProxy": [{"dest": "ru1.example.org", "port": 443}]}},
            {"id": 6, "port": 8446, "listen": "127.0.0.1", "tag": "in-8446-xhttp", "protocol": "vless", "enable": True, "remark": "AUTO FAILBACK", "sniffing": sniff, "streamSettings": {"network": "xhttp", "security": "reality", "xhttpSettings": {"path": "/sub-path"}, "realitySettings": {"settings": {}}}},
            {"id": 2, "port": 8450, "listen": "127.0.0.1", "tag": "in-8450-tcp-en1", "protocol": "vless", "enable": True, "remark": "T1", "sniffing": sniff, "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"settings": {}}, "externalProxy": [{"dest": "ru1.example.org", "port": 443}]}},
            {"id": 3, "port": 8451, "listen": "127.0.0.1", "tag": "in-8451-xhttp-en1", "protocol": "vless", "enable": False, "remark": "TF1", "sniffing": sniff, "streamSettings": {"network": "xhttp", "security": "reality", "xhttpSettings": {"path": "/"}, "realitySettings": {"settings": {}}}},
            {"id": 4, "port": 8452, "listen": "127.0.0.1", "tag": "in-8452-tcp-en2", "protocol": "vless", "enable": True, "remark": "T2", "sniffing": sniff, "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"settings": {}}, "externalProxy": [{"dest": "ru1.example.org", "port": 443}]}},
            {"id": 5, "port": 8453, "listen": "127.0.0.1", "tag": "in-8453-xhttp-en2", "protocol": "vless", "enable": False, "remark": "TF2", "sniffing": sniff, "streamSettings": {"network": "xhttp", "security": "reality", "xhttpSettings": {"path": "/"}, "realitySettings": {"settings": {}}}},
        ]
        state = {
            "xray": json.dumps({
                "routing": {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]},
                "outbounds": [
                    {"tag": "api", "protocol": "freedom"},
                    {"tag": "direct", "protocol": "freedom"},
                    {"tag": "blocked", "protocol": "blackhole"},
                ],
            }),
            "settings": {"subEnable": False},
        }

        def api_call(endpoint: str, body=None, **_kwargs):
            if endpoint == "panel/api/inbounds/list":
                return [dict(item, streamSettings=json.dumps(item["streamSettings"]), sniffing=json.dumps(item["sniffing"])) for item in live_inbounds]
            if endpoint.startswith("panel/api/inbounds/del/"):
                del_id = int(endpoint.rsplit("/", 1)[1])
                live_inbounds[:] = [item for item in live_inbounds if item["id"] != del_id]
                return None
            if endpoint.startswith("panel/api/inbounds/update/"):
                upd_id = int(endpoint.rsplit("/", 1)[1])
                for idx, item in enumerate(live_inbounds):
                    if item["id"] == upd_id:
                        live_inbounds[idx] = dict(body)
                        break
                return None
            if endpoint == "panel/api/xray/":
                return {"xraySetting": json.loads(state["xray"]), "outboundTestUrl": "https://www.gstatic.com/generate_204"}
            if endpoint == "panel/api/xray/update":
                state["xray"] = body["xraySetting"]
                return None
            if endpoint == "panel/api/setting/all":
                return dict(state["settings"])
            if endpoint == "panel/api/setting/update":
                state["settings"] = dict(body)
                with closing(sqlite3.connect(self.root / "db" / "x-ui.db")) as db:
                    for key, value in body.items():
                        db.execute("DELETE FROM settings WHERE key = ?", (key,))
                        db.execute(
                            "INSERT INTO settings (key, value) VALUES (?, ?)",
                            (key, json.dumps(value) if isinstance(value, bool) else str(value)),
                        )
                    db.commit()
                return None
            if endpoint == "panel/api/xray/routeTest":
                return {"outboundTag": "blocked"}
            return None

        api = MagicMock()
        api.call.side_effect = api_call
        with (
            patch.object(reconfigure, "_login", return_value=api),
            patch.object(reconfigure, "prepare_host", return_value=None),
            patch.object(reconfigure, "tcp_listeners", return_value=[]),
            patch.object(reconfigure, "check_dns"),
            patch.object(reconfigure, "backup_installation", return_value=self.root / "backup"),
            patch.object(reconfigure, "compose"),
            patch.object(role_apply, "compose"),
            patch.object(reconfigure, "_panel_health"),
            patch.object(reconfigure, "check_xray"),
            patch.object(role_apply, "check_xray"),
            patch.object(role_apply, "verify_running_xray"),
            patch.object(transit_mod, "check_xray"),
            patch.object(transit_mod, "verify_running_xray"),
            patch.object(transit_mod, "_wait_for_exit", return_value=True),
        ):
            reconfigure.apply_config(
                self.root, current, desired_one, {}, interactive=False, allow_remove_pinned=True, force_role_conflicts=True,
            )
        self.assertEqual([i["tag"] for i in live_inbounds], ["in-8444-tcp", "in-8446-xhttp", "in-8450-tcp-en1", "in-8451-xhttp-en1"])

        # Removing the last exit transitions to blocked pending state without scope error.
        desired_none = validate_config(base | {"transit": {"outbound_files": [], "allow_pending_exits": True}})
        with (
            patch.object(reconfigure, "_login", return_value=api),
            patch.object(reconfigure, "prepare_host", return_value=None),
            patch.object(reconfigure, "tcp_listeners", return_value=[]),
            patch.object(reconfigure, "check_dns"),
            patch.object(reconfigure, "backup_installation", return_value=self.root / "backup"),
            patch.object(reconfigure, "compose"),
            patch.object(role_apply, "compose"),
            patch.object(reconfigure, "_panel_health"),
            patch.object(reconfigure, "check_xray"),
            patch.object(role_apply, "check_xray"),
            patch.object(role_apply, "verify_running_xray"),
            patch.object(transit_mod, "check_xray"),
            patch.object(transit_mod, "verify_running_xray"),
            patch.object(transit_mod, "_wait_for_exit", return_value=True),
        ):
            reconfigure.apply_config(self.root, deepcopy(desired_one), desired_none, {}, interactive=False, allow_remove_pinned=True)
        self.assertEqual([i["tag"] for i in live_inbounds], ["in-8444-tcp", "in-8446-xhttp"])

    def test_cli_exit_add_optional_url_and_remove_flag_only(self) -> None:
        install_dir = self.root / "transit"
        install_dir.mkdir()
        en1_path = install_dir / "outbounds" / "transit-en1.json"
        en1_path.parent.mkdir()
        en1_path.write_text(
            json.dumps({
                "tag": "transit-en1", "protocol": "vless",
                "settings": {"vnext": [{"address": "en1.example.org", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111"}]}]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "a.com"}},
            }),
            encoding="utf-8",
        )
        one_cfg = validate_config({
            "role": "transit", "install_dir": str(install_dir), "domain": "ru1.example.org", "email": "ops@example.org",
            "transit": {"outbound_files": [str(en1_path)]},
        })
        # exit remove rejects positional args (flag-only --name).
        with (
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=install_dir),
            patch.object(cli, "read_config", return_value=one_cfg),
            self.assertRaises(SystemExit) as bad,
        ):
            cli.main(["exit", "remove", "en1", "--yes", "--install-dir", str(install_dir)])
        self.assertEqual(bad.exception.code, 2)

        # exit add prompts for --url in interactive terminal, and fails in --non-interactive.
        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=True),
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=install_dir),
            patch.object(cli, "read_config", return_value=one_cfg),
            self.assertRaises(SystemExit),
        ):
            cli.main(["exit", "add", "--install-dir", str(install_dir), "--non-interactive"])

        sample = self._sample_inbounds(with_warp=False)
        with (
            patch("setup3ui.cli.sys.stdin.isatty", return_value=True),
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=install_dir),
            patch.object(cli, "read_config", return_value=one_cfg),
            patch.object(exit_sync, "validate_exit_url", side_effect=lambda u, **_kw: u),
            patch.object(exit_sync, "fetch_exit_outbounds_interactive", return_value=exit_sync.extract_exit_outbounds(sample, fallback_host="en2.example.org")),
            patch("setup3ui.deploy.reconfigure.apply_config") as apply_mock,
            patch("builtins.input", return_value="https://master.en2.example.org:443/p/"),
        ):
            cli.main(["exit", "add", "--install-dir", str(install_dir)])
        self.assertFalse(apply_mock.call_args.args[2]["transit"]["allow_pending_exits"])
