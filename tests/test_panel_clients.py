"""Exercise client selection, write confirmation and secret-safe exports."""

import json
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import uuid4

from setup3ui.config import validate_config
from setup3ui.panel.api import PanelAPI, PanelResponseUnavailable
from setup3ui.panel.clients import CLIENTS, prepare_client
from setup3ui.panel.managed_inbounds import INBOUND_LIST

TCP = {"id": 1, "tag": "in-8444-tcp", "port": 8444, "protocol": "vless", "enable": True}
XHTTP = {"id": 2, "tag": "in-8443-xhttp", "port": 8443, "protocol": "vless", "enable": True}
CONFIG = {
    "https": "caddy", "panel_domain": "master.example.org", "reality": True, "direct_xhttp": True,
    "reality_backend_port": 8444, "direct_xhttp_port": 8443, "reality_address": "exit.example.org",
    "direct_xhttp_address": "exit.example.org", "cdn": [],
}


class ClientTests(TestCase):
    def setUp(self) -> None:
        self.api = Mock(spec=PanelAPI)
        self.client_id = str(uuid4())
        self.inbounds = [TCP, XHTTP, XHTTP | {"id": 3, "tag": "disabled", "enable": False}]
        self.row = None
        self.timeout = False
        self.drop_write = False
        self.link = (
            f"vless://{self.client_id}@exit.example.org:443"
            "?security=reality&type=tcp&pbk=public-key&sni=www.example.org&sid=1234"
        )
        self.api.call.side_effect = self.call

    def call(self, endpoint, body=None, **_kwargs):
        if endpoint == INBOUND_LIST:
            return self.inbounds
        if endpoint == f"{CLIENTS}/list":
            return [self.row] if self.row else []
        if endpoint == f"{CLIENTS}/links/fixture":
            return [self.link]
        if endpoint == f"{CLIENTS}/add":
            if not self.drop_write:
                self.row = {"email": "fixture", "uuid": body["client"]["id"], "enable": True, "inboundIds": body["inboundIds"]}
                self.row["flow"] = body["client"]["flow"]
        elif endpoint == f"{CLIENTS}/bulkAdjust":
            self.row["flow"] = "" if body["flow"] == "none" else body["flow"]
        elif endpoint == f"{CLIENTS}/fixture/attach":
            self.row["inboundIds"].extend(body["inboundIds"])
        else:
            raise AssertionError(endpoint)
        if self.timeout:
            raise PanelResponseUnavailable("timeout")

    def test_select_one_subset_and_all_with_same_identity(self) -> None:
        with patch("setup3ui.panel.clients.uuid4", return_value=self.client_id):
            prepare_client(self.api, CONFIG, "fixture", [TCP["tag"]]).apply(self.api)
        self.assertEqual(self.row["inboundIds"], [1])
        self.assertEqual(self.row["flow"], "xtls-rprx-vision")
        prepare_client(self.api, CONFIG, "fixture", [TCP["tag"], XHTTP["tag"]]).apply(self.api)
        self.assertEqual(self.row["inboundIds"], [1, 2])
        self.assertEqual(self.row["uuid"], self.client_id)
        self.assertFalse(prepare_client(self.api, CONFIG, "fixture", ["all"]).needs_update(self.api))
        prepare_client(self.api, CONFIG, "fixture", ["all"], flow="none").apply(self.api)
        self.assertEqual(self.row["flow"], "")
        self.assertEqual(self.row["uuid"], self.client_id)

    def test_invalid_selection_never_writes(self) -> None:
        for tags in (["all", TCP["tag"]], [TCP["tag"], "unknown"], ["disabled"]):
            with self.subTest(tags=tags), self.assertRaises(ValueError):
                prepare_client(self.api, CONFIG, "fixture", tags)
        self.assertIsNone(self.row)

    def test_timeout_confirms_write_and_exports_only_public_settings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, patch(
            "setup3ui.panel.clients.uuid4", return_value=self.client_id,
        ):
            path = Path(temporary) / "exit.json"
            self.timeout = True
            plan = prepare_client(self.api, CONFIG, "fixture", ["all"], export_path=path, export_tag=TCP["tag"])
            plan.apply(self.api)
            outbound = json.loads(path.read_text())
            self.assertEqual(outbound["tag"], "fixture")
            self.assertEqual(outbound["settings"]["vnext"][0]["users"][0]["id"], self.client_id)
            self.assertEqual(outbound["streamSettings"]["realitySettings"]["password"], "public-key")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            plan = prepare_client(self.api, CONFIG, "fixture", [TCP["tag"]], export_path=path)
            self.assertFalse(plan.needs_update(self.api))
            path.unlink()
            self.assertTrue(plan.needs_update(self.api))
            plan.apply(self.api)
            self.assertTrue(path.is_file())

    def test_export_is_stable_when_panel_rotates_reality_parameters(self) -> None:
        self.inbounds[0] = TCP | {"streamSettings": {"realitySettings": {
            "serverNames": ["www.example.org", "other.example.org"], "shortIds": ["1234", "5678"],
        }}}
        self.row = {"email": "fixture", "uuid": self.client_id, "enable": True, "inboundIds": [1]}
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "exit.json"
            plan = prepare_client(self.api, CONFIG, "fixture", [TCP["tag"]], export_path=path)
            plan.apply(self.api)
            self.link = self.link.replace("www.example.org", "other.example.org").replace("sid=1234", "sid=5678")
            self.assertFalse(plan.needs_update(self.api))

    def test_write_timeout_without_commit_fails(self) -> None:
        self.timeout = self.drop_write = True
        plan = prepare_client(self.api, CONFIG, "fixture", ["all"])
        with self.assertRaisesRegex(ValueError, "did not confirm"):
            plan.apply(self.api)

    def test_reject_ambiguous_export_and_disabled_client(self) -> None:
        with self.assertRaisesRegex(ValueError, "--export-inbound"):
            prepare_client(self.api, CONFIG, "fixture", ["all"], export_path=Path("/example/out.json"))
        self.row = {"email": "fixture", "uuid": self.client_id, "enable": False}
        with self.assertRaisesRegex(ValueError, "disabled"):
            prepare_client(self.api, CONFIG, "fixture", ["all"])

    def test_validate_profile_and_overrides(self) -> None:
        raw = {"domain": "example.org", "email": "ops@example.org", "role": "exit"}
        default = validate_config(raw)["exit_client"]
        self.assertEqual(default["name"], "transit-example")
        self.assertEqual(default["export_outbound"], "transit-example.json")
        self.assertEqual(default["inbounds"], ["all"])

        en1 = validate_config({"domain": "en1.example.org", "email": "ops@example.org", "role": "exit"})
        en2 = validate_config({"domain": "en2.example.org", "email": "ops@example.org", "role": "exit"})
        self.assertEqual(en1["exit_client"]["name"], "transit-en1")
        self.assertEqual(en1["exit_client"]["export_outbound"], "transit-en1.json")
        self.assertEqual(en1["warp_exit_client"]["name"], "warp-en1")
        self.assertEqual(en1["warp_exit_client"]["export_outbound"], "warp-en1.json")
        self.assertEqual(en2["exit_client"]["name"], "transit-en2")
        self.assertEqual(en2["warp_exit_client"]["name"], "warp-en2")
        self.assertNotEqual(en1["exit_client"]["name"], en2["exit_client"]["name"])

        custom = validate_config(raw | {"exit_client": {"name": "custom-exit", "export_outbound": "auto"}})
        self.assertEqual(custom["exit_client"]["name"], "custom-exit")
        self.assertEqual(custom["exit_client"]["export_outbound"], "custom-exit.json")

        legacy = validate_config(
            raw | {"exit_client": {"name": "ru1-transit", "export_outbound": "ru1-transit.json"}}
        )
        self.assertEqual(legacy["exit_client"]["name"], "ru1-transit")
        self.assertEqual(legacy["exit_client"]["export_outbound"], "ru1-transit.json")

        fallback = validate_config({
            "role": "exit",
            "panel_domain": "master.de1.example.org",
            "subscription_domain": "gateway.de1.example.org",
            "reality_address": "de1.example.org",
            "email": "ops@example.org",
        })
        self.assertEqual(fallback["exit_client"]["name"], "transit-de1")
        self.assertEqual(fallback["warp_exit_client"]["name"], "warp-de1")

        self.assertIs(validate_config(raw | {"exit_client": False})["exit_client"], False)
        for override in (
            {"flow": "invalid"}, {"name": "/name"}, {"inbounds": ["all", "tcp"]}, {"export_outbound": "../exit.json"},
            {"inbounds": ["tcp"], "export_inbound": "xhttp"}, {"unknown": True},
        ):
            with self.subTest(override=override), self.assertRaisesRegex(ValueError, "exit_client"):
                validate_config(raw | {"exit_client": override})
        with self.assertRaisesRegex(ValueError, "requires the exit role"):
            validate_config(raw | {"role": "panel", "exit_client": False})
