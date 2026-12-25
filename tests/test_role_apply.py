"""Check role API transactions, rollback and ownership against local snapshots."""

import json
import shutil
import sqlite3
import subprocess
import tempfile
from contextlib import closing, redirect_stdout
from copy import deepcopy
from io import StringIO
from pathlib import Path
from subprocess import CompletedProcess
from unittest import TestCase
from unittest.mock import call, patch

import yaml

from setup3ui import ASSETS
from setup3ui.config import validate_config
from setup3ui.deploy import reconfigure, role_apply, transit
from setup3ui.deploy.managed import ROLE_STATE_FILE
from setup3ui.panel.api import PanelResponseUnavailable
from setup3ui.panel.restore import settings
from setup3ui.panel.role_state import read_role_state
from setup3ui.panel.roles import load_role_inputs

MANUAL = {"type": "field", "inboundTag": ["DIRECT3"], "outboundTag": "kz"}
URL = "https://probe.example.org/check"
SECRET = "fixture-only-secret"


class LocalPanel:
    """Mirror the documented API's stored settings and let tests inject write failures."""

    def __init__(self, database: Path, template: dict) -> None:
        self.database = database
        self.template = template
        self.values = {
            "subEnable": True,
            "subJsonEnable": False,
            "subJsonRoutingRules": "",
            "subJsonDns": "",
            "subDomain": "gateway.example.org",
            "subEncrypt": False,
            "subJsonAutoDetect": False,
            "subJsonUserAgentRegex": "",
            "subUpdates": 12,
            "subRateLimitEnable": False,
            "subRateLimit": 10,
            "subShowIdentityOnAllLinks": False,
            "remarkTemplate": "",
            "subProfileMode": "none",
            "subJsonPath": "/fixture-json/",
            "subJsonURI": "",
            "twoFactorEnable": True,
            "twoFactorToken": "",
            "hasTwoFactorToken": True,
            "smtpPassword": "",
            "hasSmtpPassword": True,
            "subTitle": "Existing profile title",
        }
        self.calls: list = []
        self.write_error: Exception | None = None
        self.fail_before_write = False
        self.read_error: Exception | None = None
        self.runtime_tags: list[str] = []

    def sync(self, **settings) -> None:
        with closing(sqlite3.connect(self.database)) as db, db:
            db.executemany(
                "INSERT OR REPLACE INTO settings VALUES (?, ?)",
                [(key, str(value).lower() if type(value) is bool else value) for key, value in settings.items()],
            )

    def call(self, endpoint, body=None, **flags):
        self.calls.append((endpoint, deepcopy(body), flags))
        if endpoint in {role_apply.SETTING_READ, role_apply.XRAY_READ} and self.read_error:
            raise self.read_error
        if endpoint == role_apply.SETTING_READ:
            return deepcopy(self.values)
        if endpoint == role_apply.XRAY_READ:
            return json.dumps({
                "xraySetting": self.template, "outboundTestUrl": URL, "subscriptionOutboundTags": self.runtime_tags,
            })
        if endpoint in {role_apply.SETTING_UPDATE, role_apply.XRAY_UPDATE}:
            if self.write_error and self.fail_before_write:
                raise self.write_error
            if endpoint == role_apply.SETTING_UPDATE:
                secrets = {"twoFactorToken", "smtpPassword"}
                self.values.update({key: value for key, value in body.items() if key not in secrets})
                self.sync(**body)
            else:
                self.template = json.loads(body["xraySetting"])
                self.sync(xrayTemplateConfig=body["xraySetting"], xrayOutboundTestUrl=body["outboundTestUrl"])
            if self.write_error:
                raise self.write_error
        if endpoint == role_apply.XRAY_RESTART or endpoint in {role_apply.SETTING_UPDATE, role_apply.XRAY_UPDATE}:
            return None
        raise AssertionError(endpoint)


class RoleApplyTest(TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.directory = self.root / "panel"
        self.db = self.directory / "db" / "x-ui.db"
        self.db.parent.mkdir(parents=True)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)")
        for name in ("roles", "presets"):
            shutil.copytree(ASSETS / name, self.directory / name)
        (self.directory / "compose.yml").write_text("services: {panel: {}}\n", encoding="utf-8")
        self.caddy = self.directory / "caddy-config" / "Caddyfile"
        self.caddy.parent.mkdir()
        template = json.loads((ASSETS / "xray-default.json").read_text(encoding="utf-8"))
        template["outbounds"].append({"tag": "kz", "protocol": "freedom", "settings": {"id": SECRET}})
        template["routing"]["rules"].append(MANUAL)
        self.api = LocalPanel(self.db, template)
        self.api.sync(
            xrayTemplateConfig=json.dumps(template), xrayOutboundTestUrl=URL, twoFactorToken=SECRET, smtpPassword=SECRET,
        )
        self.output = self.enterContext(redirect_stdout(StringIO()))
        self.compose = self.enterContext(patch.object(reconfigure, "compose"))
        self.login = self.enterContext(patch.object(reconfigure, "_login", return_value=self.api))
        self.enterContext(patch.object(reconfigure, "tcp_listeners", return_value=[]))
        self.dns = self.enterContext(patch.object(reconfigure, "check_dns"))
        self.health = self.enterContext(patch.object(reconfigure, "_panel_health"))
        self.validator = self.enterContext(patch.object(role_apply, "compose", side_effect=self.simulate_core))
        self.json_health = self.enterContext(patch.object(role_apply, "verify_https"))
        self.state_path = self.directory / ROLE_STATE_FILE


    def simulate_core(self, _directory, *args, **_kwargs):
        if "cat" in args:
            template = json.loads(settings(self.db)["xrayTemplateConfig"])
            return CompletedProcess(args, 0, json.dumps(template))
        if any("api lsrules" in argument for argument in args):
            template = json.loads(settings(self.db)["xrayTemplateConfig"])
            rules = [{"tag": rule.get("outboundTag", ""), "ruleTag": rule.get("ruleTag", "")}
                     for rule in template["routing"]["rules"]
                     if rule.get("enabled") is not False or rule.get("outboundTag") == "api"]
            return CompletedProcess(args, 0, json.dumps({"rules": rules}))
        return CompletedProcess(args, 0, "")

    def config(self, role: str, **overrides) -> dict:
        config = validate_config({
            "role": role, "domain": "example.org", "email": "ops@example.org", "install_dir": str(self.directory),
        } | ({"reality": False, "direct_xhttp": False, "warp": False} if role == "exit" else {}) | overrides)
        return config

    def with_settings(self, config: dict, **settings) -> dict:
        path = self.root / "xui-settings.yml"
        path.write_text(yaml.safe_dump(settings), encoding="utf-8")
        return config | {"xui_settings_file": str(path)}

    def save_config(self, config: dict) -> None:
        (self.directory / "config.yml").write_text(yaml.safe_dump(config), encoding="utf-8")
        self.caddy.write_text(reconfigure.render_caddy(config), encoding="utf-8")

    def fresh(self, config: dict) -> None:
        self.save_config(config)
        plan = role_apply.prepare_role(self.directory, config, load_role_inputs(config), self.api, fresh=True)
        role_apply.write_role(self.directory, self.api, plan)
        role_apply.finish_role(self.directory, config, plan)

    def custom_route(self, domain: str, rule_tag: str | None = None) -> str:
        path = self.root / "route.json"
        rule = {"type": "field", "domain": [f"domain:{domain}"], "outboundTag": "blocked"}
        if rule_tag is not None:
            rule["ruleTag"] = rule_tag
        path.write_text(json.dumps({
            "domainStrategy": "IPIfNonMatch", "rules": [rule],
        }), encoding="utf-8")
        return str(path)

    def test_pending_transit_timeout_rolls_back_only_after_a_write(self) -> None:
        outbound_file = self.root / "exit.json"
        outbound = {"tag": "fixture-exit", "protocol": "freedom"}
        outbound_file.write_text(json.dumps(outbound), encoding="utf-8")
        inbound_tag = "fixture-inbound"
        config = self.config(
            "transit", reality_tag=inbound_tag, direct_xhttp=False, pinned_exits_enabled=False,
            transit={"outbound_files": [str(outbound_file)]},
        )
        self.save_config(config)
        original_call = self.api.call

        def call_panel(endpoint, body=None, **flags):
            if endpoint == transit.INBOUNDS:
                return [{
                    "id": 1, "tag": inbound_tag, "enable": True, "port": 8444,
                    "protocol": "vless", "remark": config["reality_remark"],
                    "subSortIndex": 100_000_000,
                    "streamSettings": {
                        "network": "tcp", "security": "reality",
                        "realitySettings": {"settings": {"fingerprint": "firefox"}},
                    },
                    "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
                }]
            if endpoint == "panel/api/hosts/byInbound/1":
                return [{"hosts": [config["reality_address"]], "port": 443, "remark": "example", "isDisabled": False}]
            if endpoint == transit.ROUTE_TEST:
                return {"outboundTag": "blocked"}
            return original_call(endpoint, body, **flags)

        with (
            patch.object(self.api, "call", side_effect=call_panel),
            patch.object(transit, "_wait_for_exit", return_value=False),
            patch.object(reconfigure, "restore_snapshot", wraps=reconfigure.restore_snapshot) as restore,
        ):
            prepared = transit.prepare_transit(self.directory, config, load_role_inputs(config), self.api, fresh=True)
            role_apply.write_role(self.directory, self.api, prepared.staged)
            role_apply.finish_role(self.directory, config, prepared.staged)
            saved_template = settings(self.db)["xrayTemplateConfig"]
            saved_state = self.state_path.read_bytes()
            self.api.calls.clear()

            with self.assertRaises(transit.TransitActivationTimeout):
                reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
            self.assertFalse(any(flags.get("write") for _, _, flags in self.api.calls))
            self.compose.assert_not_called()
            restore.assert_not_called()

            outbound_file.write_text(
                json.dumps(outbound | {"settings": {"domainStrategy": "UseIPv4"}}), encoding="utf-8",
            )
            with self.assertRaises(transit.TransitActivationTimeout):
                reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
            self.assertTrue(any(endpoint == role_apply.XRAY_UPDATE for endpoint, _, _ in self.api.calls))
            restore.assert_called_once()
            self.assertEqual(self.compose.call_args_list, [
                call(self.directory, "stop", "panel"),
                call(self.directory, "up", "-d", "--no-deps", "panel"),
            ])
            self.assertEqual(settings(self.db)["xrayTemplateConfig"], saved_template)
            self.assertEqual(self.state_path.read_bytes(), saved_state)

    def test_exit_reapplies_same_path_replaces_owned_rule_and_skips_duplicate_update(self) -> None:
        config = self.config("exit", routing_file=self.custom_route("old.example.org"))
        self.fresh(config)
        old_state = read_role_state(self.directory, "exit")
        self.custom_route("new.example.org")
        reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
        rules = self.api.template["routing"]["rules"]
        self.assertEqual(rules[-1], MANUAL)
        self.assertEqual([rule["domain"] for rule in rules if "domain" in rule], [["domain:new.example.org"]])
        self.assertNotIn(SECRET, self.state_path.read_text())
        state = read_role_state(self.directory, "exit")
        self.assertNotEqual(state["files"], old_state["files"])
        self.assertNotEqual(state["objects"], old_state["objects"])
        updates = [item for item in self.api.calls if item[0] == role_apply.XRAY_UPDATE]
        self.assertEqual(len(updates), 2)
        self.assertEqual(updates[1][1]["outboundTestUrl"], URL)
        self.assertEqual(updates[1][2], {"form": True, "sensitive": True, "write": True})
        self.assertEqual(settings(self.db)["xrayOutboundTestUrl"], URL)
        reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
        self.assertEqual(len([item for item in self.api.calls if item[0] == role_apply.XRAY_UPDATE]), 2)
        self.assertIn("Settings already match.", self.output.getvalue())

    def test_exact_manual_duplicate_keeps_ownership_when_removed_from_same_file(self) -> None:
        config = self.config("exit", routing_file=self.custom_route("old.example.org"))
        self.fresh(config)
        manual = {"type": "field", "domain": ["domain:kz-fixture.example.org"], "outboundTag": "direct"}
        self.api.template["routing"]["rules"].append(manual)
        self.api.sync(xrayTemplateConfig=json.dumps(self.api.template))
        new_role = {"type": "field", "domain": ["domain:new.example.org"], "outboundTag": "blocked"}
        path = Path(config["routing_file"])
        path.write_text(json.dumps({"rules": [manual, new_role]}), encoding="utf-8")

        reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
        matching = [rule for rule in self.api.template["routing"]["rules"] if rule.get("domain") == manual["domain"]]
        self.assertEqual(matching, [manual])
        self.assertEqual(self.api.template["routing"]["rules"][3], manual)
        self.assertEqual(self.api.template["routing"]["rules"][4]["domain"], new_role["domain"])

        path.write_text(json.dumps({"rules": [new_role]}), encoding="utf-8")
        reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
        unmarked = role_apply._without_xray_revision(self.api.template)
        self.assertEqual(unmarked["routing"]["rules"][-2:], [MANUAL, manual])
        self.assertEqual(self.api.template["routing"]["rules"][3]["domain"], new_role["domain"])

    def test_disabled_manual_rules_do_not_replace_active_role_rules(self) -> None:
        config = self.config("exit", routing_file=self.custom_route("old.example.org"))
        self.fresh(config)
        active = [
            {"type": "field", "domain": [f"domain:{domain}.example.org"], "outboundTag": "blocked"}
            for domain in ("same-target", "other-target")
        ]
        manual = [
            active[0] | {"enabled": False, "ruleTag": "manual-block"},
            active[1] | {"enabled": False, "ruleTag": "manual-direct", "outboundTag": "direct"},
        ]
        self.api.template["routing"]["rules"].extend(manual)
        self.api.sync(xrayTemplateConfig=json.dumps(self.api.template))
        path = Path(config["routing_file"])
        path.write_text(json.dumps({"rules": active}), encoding="utf-8")

        reconfigure.apply_config(self.directory, config, config, {}, interactive=False)

        for rule in manual:
            matches = [item for item in self.api.template["routing"]["rules"] if item.get("domain") == rule["domain"]]
            self.assertEqual(len(matches), 2)
            managed, saved_manual = matches
            self.assertIsNot(managed.get("enabled"), False)
            self.assertEqual(managed["outboundTag"], "blocked")
            self.assertEqual(saved_manual, rule)

        before = settings(self.db)["xrayTemplateConfig"]
        reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
        self.assertEqual(settings(self.db)["xrayTemplateConfig"], before)
        path.write_text(json.dumps({"rules": []}), encoding="utf-8")
        reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
        self.assertEqual([item for item in self.api.template["routing"]["rules"] if "domain" in item], manual)

    def test_drift_errors_before_snapshot_and_force_replaces_only_owned_rule(self) -> None:
        config = self.config("exit", routing_file=self.custom_route("new.example.org"))
        self.fresh(config)
        self.api.template["routing"]["rules"][3]["outboundTag"] = "direct"
        self.api.sync(xrayTemplateConfig=json.dumps(self.api.template))
        self.api.calls.clear()
        initial = self.state_path.read_bytes()
        with patch.object(reconfigure, "backup_installation") as backup:
            with self.assertRaisesRegex(ValueError, r"Use --force-role-conflicts.*\n- routing/rules/"):
                reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
        backup.assert_not_called()
        self.assertEqual(self.state_path.read_bytes(), initial)
        reconfigure.apply_config(self.directory, config, config, {}, interactive=False, force_role_conflicts=True)
        rules = self.api.template["routing"]["rules"]
        self.assertEqual(rules[3]["outboundTag"], "blocked")
        self.assertEqual(rules[-1], MANUAL)

    def test_panel_round_trips_all_settings_and_checks_json_handler(self) -> None:
        config = self.config("panel")
        self.fresh(config)
        update = next(item[1] for item in self.api.calls if item[0] == role_apply.SETTING_UPDATE)
        self.assertTrue(update["twoFactorEnable"])
        self.assertNotIn("twoFactorToken", update)
        self.assertEqual(update["subTitle"], "Existing profile title")
        self.assertNotIn("hasTwoFactorToken", update)
        self.assertEqual(settings(self.db)["twoFactorToken"], SECRET)
        self.assertEqual(settings(self.db)["smtpPassword"], SECRET)

        self.assertEqual(settings(self.db)["subJsonURI"], "https://gateway.example.org/fixture-json/")
        self.assertTrue(update["subJsonEnable"])
        self.assertIn("DirectSites", json.loads(update["subJsonRoutingRules"]))
        self.assertTrue(all(item[0] != role_apply.XRAY_UPDATE for item in self.api.calls))
        self.assertEqual(
            [item for item in self.validator.call_args_list if "restart" in item.args],
            [call(self.directory, "restart", "panel")],
        )
        self.assertEqual(self.json_health.call_args.args[:2], ("gateway.example.org", 443))
        self.assertEqual(self.json_health.call_args.kwargs["header"], ("Cache-Control", "no-store"))
        disabled = self.with_settings(config, subEnable=False)
        reconfigure.apply_config(self.directory, config, disabled, {}, interactive=False)
        self.assertEqual(settings(self.db)["subEnable"], "false")
        self.assertEqual(self.json_health.call_count, 1)
        self.assertEqual(settings(self.db)["smtpPassword"], SECRET)

    def test_role_free_rereads_settings_and_skips_a_no_op(self) -> None:
        config = self.with_settings(self.config("none"), subTitle="First")
        self.fresh(config)
        self.assertEqual(settings(self.db)["subTitle"], "First")
        self.api.calls.clear()
        self.validator.reset_mock()
        reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
        self.assertEqual([item[0] for item in self.api.calls], [role_apply.SETTING_READ])
        self.validator.assert_not_called()
        self.with_settings(config, subTitle="Second", smtpPassword="new-fixture-secret")
        reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
        self.assertEqual(settings(self.db)["subTitle"], "Second")
        self.assertEqual(settings(self.db)["smtpPassword"], "new-fixture-secret")
        self.assertNotIn("new-fixture-secret", self.output.getvalue())
        self.assertNotIn("smtpPassword", self.state_path.read_text())

    def test_panel_rolls_back_if_settings_change_after_restart(self) -> None:
        config = self.config("none")
        self.save_config(config)
        previous = settings(self.db)
        desired = self.with_settings(config, subTitle="Updated")

        def overwrite_after_restart(directory, *args, **kwargs):
            if args == ("restart", "panel"):
                self.api.sync(subTitle="Different")
            return self.simulate_core(directory, *args, **kwargs)

        self.validator.side_effect = overwrite_after_restart
        with self.assertRaisesRegex(ValueError, "after restarting the panel: subTitle"):
            reconfigure.apply_config(self.directory, config, desired, {}, interactive=False)
        self.assertEqual(settings(self.db), previous)
        self.assertFalse(self.state_path.exists())
        self.assertIn("Previous installation restored", self.output.getvalue())

    def test_malformed_panel_routing_fields_stop_before_snapshot(self) -> None:
        routing = self.root / "client-routing.json"
        config = self.config("panel", xui_settings_file=str(routing))
        routing.write_text(
            'subJsonRoutingRules: {"DirectSites":["domain:old.example.org"],"Extension":{"accepted":true}}'
        )
        self.fresh(config)
        initial = self.state_path.read_bytes()
        self.api.calls.clear()
        malformed = (
            ("DirectSites", "domain:wrong.example.org", "list of strings"),
            ("BlockIp", ["192.0.2.1", 2], "list of strings"),
            ("DomainStrategy", True, "must be a string"),
            ("RouteOrder", ["block", "direct"], "must be a string"),
            ("DnsHosts", {"example.org": False}, "must map names to strings"),
        )
        with patch.object(reconfigure, "backup_installation") as backup:
            for field, value, expected in malformed:
                with self.subTest(field=field):
                    routing.write_text(json.dumps({"subJsonRoutingRules": {field: value}}))
                    with self.assertRaisesRegex(ValueError, expected):
                        reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
        self.assertEqual(self.api.calls, [])
        self.assertEqual(self.state_path.read_bytes(), initial)
        backup.assert_not_called()
    def test_successful_timeout_is_confirmed_and_unconfirmed_timeout_rolls_back(self) -> None:
        config = self.config("exit", routing_file=self.custom_route("first.example.org"))
        self.fresh(config)
        self.api.write_error = PanelResponseUnavailable("missing write response")
        self.custom_route("second.example.org")
        reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
        self.assertNotIn("Previous installation restored", self.output.getvalue())
        old_state = self.state_path.read_bytes()
        old_db = settings(self.db)
        self.api.fail_before_write = True
        self.custom_route("third.example.org")
        with self.assertRaisesRegex(ValueError, "did not confirm the Xray template write"):
            reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
        self.assertEqual(settings(self.db), old_db)
        self.assertEqual(self.state_path.read_bytes(), old_state)
        self.assertEqual(self.compose.call_args_list[-2:], [
            call(self.directory, "stop", "panel"), call(self.directory, "up", "-d", "--no-deps", "panel"),
        ])
        self.health.assert_called_with(self.directory, config)
        self.assertIn("Previous installation restored", self.output.getvalue())

    def test_partial_write_and_unavailable_readback_rolls_back_without_login(self) -> None:
        config = self.config("exit", routing_file=self.custom_route("first.example.org"))
        self.fresh(config)
        old_state = self.state_path.read_bytes()
        old_db = settings(self.db)
        self.custom_route("second.example.org")
        original = self.api.call

        def failed_setting(endpoint, body=None, **flags):
            if endpoint == role_apply.SETTING_UPDATE:
                self.assertIn("domain:second.example.org", settings(self.db)["xrayTemplateConfig"])
                self.api.sync(subEnable=False)
                self.api.read_error = PanelResponseUnavailable("fixture readback unavailable")
                raise PanelResponseUnavailable("fixture request timeout")
            return original(endpoint, body, **flags)

        with patch.object(self.api, "call", side_effect=failed_setting):
            with self.assertRaisesRegex(PanelResponseUnavailable, "fixture readback unavailable"):
                reconfigure.apply_config(
                    self.directory, config, self.with_settings(config, subEnable=False), {}, interactive=False,
                )
        self.assertEqual(settings(self.db), old_db)
        self.assertEqual(self.state_path.read_bytes(), old_state)
        self.login.assert_called_once()
        self.health.assert_called_once_with(self.directory, config)
        self.assertIn("Previous installation restored", self.output.getvalue())

    def test_timeout_on_settings_update_restarts_when_readback_confirms_it(self) -> None:
        config = self.config("panel")
        self.fresh(config)
        self.api.write_error = PanelResponseUnavailable("fixture request timeout")
        self.validator.reset_mock()
        disabled = self.with_settings(config, subEnable=False)
        reconfigure.apply_config(self.directory, config, disabled, {}, interactive=False)
        self.assertEqual(settings(self.db)["subEnable"], "false")
        self.assertEqual(
            [item for item in self.validator.call_args_list if "restart" in item.args],
            [call(self.directory, "restart", "panel")],
        )
        self.health.assert_called_once_with(self.directory, disabled)
        self.assertNotIn("Previous installation restored", self.output.getvalue())

    def test_preserves_runtime_subscription_target_without_injecting_outbound(self) -> None:
        config = self.config("exit", routing_file=self.custom_route("first.example.org"))
        self.fresh(config)
        manual = {"type": "field", "inboundTag": ["GUI-SUB"], "outboundTag": "subscription-fixture"}
        self.api.template["routing"]["rules"].append(manual)
        self.api.runtime_tags = ["subscription-fixture"]
        self.api.sync(xrayTemplateConfig=json.dumps(self.api.template))
        self.custom_route("second.example.org")
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TABLE outbound_subscriptions (enabled INTEGER, last_fetched_outbounds TEXT)")
            db.executemany("INSERT INTO outbound_subscriptions VALUES (?, ?)", [
                (1, json.dumps([{"tag": "subscription-fixture", "settings": {"password": SECRET}}])),
                (0, json.dumps([{"tag": "disabled-fixture"}])),
                (1, "{"),
            ])
        preview = role_apply.render_live_role(self.directory, config, load_role_inputs(config))
        self.assertEqual(preview["routing"]["rules"][-1], manual)
        self.assertNotIn("subscription-fixture", {item["tag"] for item in preview["outbounds"]})
        self.assertNotIn(SECRET, json.dumps(preview))
        reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
        self.assertEqual(self.api.template["routing"]["rules"][-1], manual)
        self.assertNotIn("subscription-fixture", {item["tag"] for item in self.api.template["outbounds"]})
        Path(config["routing_file"]).write_text(json.dumps({"rules": [
            {"type": "field", "domain": ["domain:wrong.example.org"], "outboundTag": "disabled-fixture"},
        ]}))
        with self.assertRaisesRegex(ValueError, "unknown outboundTag"):
            role_apply.render_live_role(self.directory, config, load_role_inputs(config))
        with self.assertRaisesRegex(ValueError, "unknown outboundTag"):
            reconfigure.apply_config(self.directory, config, config, {}, interactive=False)

    def test_rejects_exit_if_subscribed_outbound_precedes_direct_at_runtime(self) -> None:
        config = self.config("exit")
        self.fresh(config)
        self.api.runtime_tags = ["prepended-fixture"]
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                "CREATE TABLE outbound_subscriptions (enabled INTEGER, prepend INTEGER, last_fetched_outbounds TEXT)"
            )
            db.execute("INSERT INTO outbound_subscriptions VALUES (1, 1, ?)", (
                json.dumps([{"tag": "prepended-fixture", "protocol": "freedom"}]),
            ))
        old_state = self.state_path.read_bytes()
        with patch.object(reconfigure, "backup_installation") as backup:
            with self.assertRaisesRegex(ValueError, "direct as the first runtime Xray outbound"):
                reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
        backup.assert_not_called()
        self.assertEqual(self.state_path.read_bytes(), old_state)
        with self.assertRaisesRegex(ValueError, "direct as the first runtime Xray outbound"):
            role_apply.render_live_role(self.directory, config, load_role_inputs(config))

    def test_malformed_dns_override_does_not_read_or_write_panel_config(self) -> None:
        dns = self.root / "role-dns.json"
        dns.write_text('{"servers":["192.0.2.53"]}')
        config = self.config("exit", dns_file=str(dns))
        self.fresh(config)
        self.api.calls.clear()
        dns.write_text('{"servers":{}}')
        with patch.object(reconfigure, "backup_installation") as backup:
            with self.assertRaisesRegex(ValueError, "dns_file servers must be a list"):
                reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
        backup.assert_not_called()
        self.assertEqual(self.api.calls, [])

    def test_failure_after_xray_write_rolls_back_all_snapshot_files_and_keeps_2fa(self) -> None:
        config = self.config("exit", routing_file=self.custom_route("old.example.org"))
        self.fresh(config)
        old_state = self.state_path.read_bytes()
        old_db = settings(self.db)
        original_config = self.directory / "config.yml"
        old_yaml = original_config.read_bytes()
        original_compose = self.directory / "compose.yml"
        old_compose = original_compose.read_bytes()
        old_caddy = self.caddy.read_bytes()
        self.custom_route("new.example.org")

        def unhealthy(*_args):
            self.health.side_effect = None
            self.state_path.write_text("{}")
            original_config.write_text("broken")
            original_compose.write_text("broken")
            self.caddy.write_text("broken")
            raise ValueError("fixture health failure")

        self.health.side_effect = unhealthy
        with self.assertRaisesRegex(ValueError, "fixture health failure"):
            reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
        self.assertEqual(settings(self.db), old_db)
        self.assertEqual(settings(self.db)["twoFactorToken"], SECRET)
        self.assertEqual(self.state_path.read_bytes(), old_state)
        self.assertEqual(original_config.read_bytes(), old_yaml)
        self.assertEqual(original_compose.read_bytes(), old_compose)
        self.assertEqual(self.caddy.read_bytes(), old_caddy)
        self.login.assert_called_once()

    def test_preflight_rejects_bad_geodata_or_api_and_role_change_without_backup(self) -> None:
        config = self.config("exit", routing_file=self.custom_route("first.example.org"))
        self.fresh(config)
        self.custom_route("second.example.org")
        self.validator.side_effect = subprocess.CalledProcessError(68, "docker", stderr=SECRET)
        with patch.object(reconfigure, "backup_installation") as backup:
            with self.assertRaisesRegex(ValueError, "Run x-ui update-all-geofiles"):
                reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
            self.api.read_error = PanelResponseUnavailable("fixture unreachable")
            with self.assertRaisesRegex(ValueError, "fixture unreachable"):
                reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
            with self.assertRaisesRegex(ValueError, "from exit to panel"):
                reconfigure.apply_config(self.directory, config, config | {"role": "panel"}, {}, interactive=False)
        backup.assert_not_called()

    def test_check_xray_downloads_missing_geofiles_once_via_api(self) -> None:
        template = {
            "routing": {
                "rules": [
                    {"type": "field", "ip": ["ext:geoip_RU.dat:yandex"], "outboundTag": "blocked"},
                    {"type": "field", "domain": ["!ext:geosite_RU.dat:ru-available-only-inside"], "outboundTag": "direct"},
                ]
            }
        }
        api_calls: list[tuple[str, dict[str, object], float | None]] = []

        class GeoAPI:
            def call(self, endpoint, body=None, **kwargs):
                api_calls.append((endpoint, body, kwargs.get("timeout")))
                return None

        self.validator.side_effect = [
            subprocess.CalledProcessError(68, "docker"),
            CompletedProcess([], 0, ""),
        ]
        role_apply.check_xray(self.directory, template, api=GeoAPI())  # type: ignore[arg-type]
        self.assertEqual(
            api_calls,
            [
                ("panel/api/server/updateGeofile/geoip_RU.dat", {}, 180.0),
                ("panel/api/server/updateGeofile/geosite_RU.dat", {}, 180.0),
            ],
        )
        self.validator.side_effect = subprocess.CalledProcessError(68, "docker")
        with self.assertRaisesRegex(ValueError, "Run x-ui update-all-geofiles"):
            role_apply.check_xray(self.directory, template, api=GeoAPI())  # type: ignore[arg-type]

        # Templates without downloadable geofile references skip the RU geodata pre-check.
        self.validator.reset_mock()
        self.validator.side_effect = None
        self.validator.return_value = CompletedProcess([], 0, "")
        api_calls.clear()
        role_apply.check_xray(self.directory, {"routing": {"rules": []}}, api=GeoAPI())  # type: ignore[arg-type]
        self.assertEqual(api_calls, [])
        script = self.validator.call_args.args[-1]
        self.assertNotIn("test -f /app/bin/", script)
        self.assertNotIn("exit 68", script)

    def test_live_preview_is_read_only_and_legacy_api_read_does_not_heal(self) -> None:
        config = self.config("exit", routing_file=self.custom_route("new.example.org"))
        self.fresh(config)
        self.api.sync(xrayTemplateConfig=json.dumps({"xraySetting": self.api.template}))
        snapshot = self.db.read_bytes()
        state = self.state_path.read_bytes()
        self.api.calls.clear()
        preview = role_apply.render_live_role(self.directory, config, load_role_inputs(config))
        self.assertEqual(preview["routing"]["rules"][-1], MANUAL)
        self.assertNotIn(SECRET, json.dumps(preview))
        self.assertEqual(self.db.read_bytes(), snapshot)
        self.assertEqual(self.state_path.read_bytes(), state)
        role_apply.prepare_role(self.directory, config, load_role_inputs(config), self.api)
        self.assertTrue(all(item[0] != role_apply.XRAY_READ for item in self.api.calls))
        self.assertEqual(self.db.read_bytes(), snapshot)

    def test_restart_success_with_stale_live_router_rolls_back_and_verifies_restored_core(self) -> None:
        rule_tag = "fixture-stable-tag"
        dns = self.root / "dns.json"
        dns.write_text(json.dumps({"servers": ["192.0.2.1"]}))
        config = self.config("exit", routing_file=self.custom_route("old.example.org", rule_tag), dns_file=str(dns))
        self.fresh(config)
        old_state = self.state_path.read_bytes()
        saved = settings(self.db)["xrayTemplateConfig"]
        saved_rules = json.loads(saved)["routing"]["rules"]
        observed = []

        def stale_routes(directory, *args, **kwargs):
            if any("api lsrules" in argument for argument in args):
                observed.append(settings(self.db)["xrayTemplateConfig"])
                rules = [{"tag": rule.get("outboundTag", ""), "ruleTag": rule.get("ruleTag", "")}
                         for rule in saved_rules]
                return CompletedProcess(args, 0, json.dumps({"rules": rules}))
            return self.simulate_core(directory, *args, **kwargs)

        self.validator.side_effect = stale_routes
        for change, expected in (("rule", "new.example.org"), ("dns", "192.0.2.2")):
            with self.subTest(change=change):
                self.api.template = json.loads(saved)
                if change == "rule":
                    self.custom_route(expected, rule_tag)
                else:
                    self.custom_route("old.example.org", rule_tag)
                    dns.write_text(json.dumps({"servers": [expected]}))
                observed.clear()
                self.login.reset_mock()
                with (
                    patch.object(role_apply, "XRAY_RUNTIME_TIMEOUT", 0),
                    self.assertRaisesRegex(ValueError, "running Xray configuration does not match"),
                ):
                    reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
                self.assertIn(expected, observed[0])
                self.assertEqual(observed[-1], saved)
                self.assertEqual(settings(self.db)["xrayTemplateConfig"], saved)
                self.assertEqual(self.state_path.read_bytes(), old_state)
                self.login.assert_called_once()
                self.assertIn("Previous installation restored", self.output.getvalue())

    def test_proxy_502_after_post_is_confirmed_by_readback_or_rolled_back(self) -> None:
        from unittest.mock import MagicMock
        from setup3ui.panel.api import PanelAPI

        config = self.config("exit", routing_file=self.custom_route("original.example.org"))
        self.fresh(config)
        upstream = self.api.call
        response = MagicMock(status=502)
        response.read.return_value = b"Bad gateway"
        connection = MagicMock()
        connection.getresponse.return_value = response
        with patch("setup3ui.panel.api._LoopbackHTTPS", return_value=connection):
            transport = PanelAPI("master.example.org", 443, "/private/")
        self.custom_route("accepted.example.org")
        for accepted in (True, False):
            with self.subTest(accepted=accepted):
                def forward(endpoint, body=None, **kwargs):
                    if endpoint != role_apply.XRAY_UPDATE:
                        return upstream(endpoint, body, **kwargs)
                    if accepted:
                        upstream(endpoint, body, **kwargs)
                    return transport.call(endpoint, body, **kwargs)

                with patch.object(self.api, "call", side_effect=forward):
                    if accepted:
                        reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
                        self.assertIn("accepted.example.org", settings(self.db)["xrayTemplateConfig"])
                        old_state = self.state_path.read_bytes()
                        self.custom_route("not-accepted.example.org")
                    else:
                        with self.assertRaisesRegex(ValueError, "did not confirm"):
                            reconfigure.apply_config(self.directory, config, config, {}, interactive=False)
                        self.assertNotIn("not-accepted.example.org", settings(self.db)["xrayTemplateConfig"])
                        self.assertEqual(self.state_path.read_bytes(), old_state)
        self.assertEqual(connection.request.call_count, 2)

    def test_runtime_matches_checks_exit_direct_domain_strategy(self) -> None:
        config = self.config("exit")
        self.fresh(config)
        expected = role_apply._without_xray_revision(self.api.template)
        actual = deepcopy(expected)
        reported = {
            "rules": [{"ruleTag": rule.get("ruleTag", ""), "tag": rule.get("outboundTag", "")}
                      for rule in expected["routing"]["rules"]],
        }
        self.assertTrue(role_apply._runtime_matches(expected, actual, reported, role="exit"))
        actual["outbounds"][0]["streamSettings"]["sockopt"]["domainStrategy"] = "AsIs"
        self.assertFalse(role_apply._runtime_matches(expected, actual, reported, role="exit"))
