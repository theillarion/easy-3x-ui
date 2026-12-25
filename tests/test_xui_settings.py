"""Check settings file validation and overlay behavior before panel changes."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

import yaml

from setup3ui.config import read_config
from setup3ui.panel.roles import load_role_inputs
from setup3ui.panel.xui_settings import read_xui_settings


class XuiSettingsTests(TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.path = self.root / "settings.yml"

    def test_defaults_and_file_for_all_roles(self) -> None:
        config_path = self.root / "config.yml"
        for role in ("panel", "transit", "exit", "none"):
            with self.subTest(role=role):
                raw = {
                    "role": role, "domain": "example.org", "email": "ops@example.org",
                    "install_dir": str(self.root / "install"),
                }
                if role == "transit":
                    raw["transit"] = {"allow_pending_exits": True}
                config_path.write_text(yaml.safe_dump(raw))
                defaults = load_role_inputs(read_config(config_path, False)).xui_settings
                self.assertEqual(defaults.get("subEnable"), None if role == "none" else True)
                for path in (self.path.name, str(self.path)):
                    with self.subTest(path=path):
                        config_path.write_text(yaml.safe_dump(raw | {"xui_settings_file": path}))
                        self.path.write_text("{}\n")
                        config = read_config(config_path, False)
                        self.assertEqual(config["xui_settings_file"], str(self.path))
                        self.assertEqual(load_role_inputs(config).xui_settings, defaults)
                        routing = {"ProxySites": ["domain:second.example.org", "domain:first.example.org"]}
                        self.path.write_text(yaml.safe_dump({
                            "subEnable": False, "subJsonRoutingRules": routing,
                            "subJsonDns": {"servers": ["192.0.2.53"]},
                        }))
                        merged = load_role_inputs(config).xui_settings
                        self.assertIs(merged["subEnable"], False)
                        self.assertEqual(json.loads(merged["subJsonRoutingRules"]), routing)
                        self.assertEqual(json.loads(merged["subJsonDns"]), {"servers": ["192.0.2.53"]})
                        self.path.write_text("subJsonDns: ''\n")
                        self.assertEqual(load_role_inputs(config).xui_settings, defaults | {"subJsonDns": ""})

    def test_bad_values_identify_file_and_field(self) -> None:
        cases = [
            ("subEnable: 'false'", "subEnable must be true or false"),
            ("unknown: true", "unknown is an unknown"),
            ("webPort: 2053", "webPort is managed"),
            ("subUpdates: true", "subUpdates must be an integer"),
            ("subRateLimit: 0", "subRateLimit must be between"),
            ("subUpdates: 525601", "subUpdates must be between"),
            ("subTitle: 123", "subTitle must be a string"),
            ("subProfileMode: invalid", "subProfileMode must be one of"),
            ("subJsonDns: {", "Invalid YAML"),
            ("subJsonDns: [unknown]", "subJsonDns must be a YAML mapping"),
            ("subJsonDns: {number: .inf}", "subJsonDns must contain JSON-compatible data"),
            ("subJsonRoutingRules: {RemoteDNSIP: 1}", "subJsonRoutingRules.RemoteDNSIP must be a string"),
            ("smtpPassword: ''", "smtpPassword must be non-empty"),
            ("subEnable: true\nsubEnable: false", "Duplicate field 'subEnable'"),
            ("[]", "settings must be a YAML mapping"),
        ]
        for body, error in cases:
            with self.subTest(body=body), self.assertRaisesRegex(ValueError, error) as failure:
                self.path.write_text(body)
                read_xui_settings(self.path)
            self.assertIn(str(self.path), str(failure.exception))

    def test_missing_file_and_invalid_path(self) -> None:
        with self.assertRaisesRegex(ValueError, "Could not read 3x-ui settings file"):
            read_xui_settings(self.path)
        config = self.root / "config.yml"
        config.write_text("xui_settings_file: false\n")
        with self.assertRaisesRegex(ValueError, "xui_settings_file must be a non-empty path"):
            read_config(config, False)

    def test_normalizes_api_values(self) -> None:
        self.path.write_text("twoFactorToken: ' jbswy3dpehpk3pxp= '\nsubJsonUserAgentRegex: '  ^app/  '\n")
        self.assertEqual(read_xui_settings(self.path), {
            "twoFactorToken": "JBSWY3DPEHPK3PXP",
            "subJsonUserAgentRegex": "^app/",
        })

    def test_v313_settings_validation(self) -> None:
        self.path.write_text(
            "inboundListOrder: subSortIndex\n"
            "subHwidManualImportOnPage: true\n"
            "clientTrafficAlertMB: 5000\n"
            "clientTrafficAlertMinutes: 30\n"
        )
        self.assertEqual(read_xui_settings(self.path), {
            "inboundListOrder": "subSortIndex",
            "subHwidManualImportOnPage": True,
            "clientTrafficAlertMB": 5000,
            "clientTrafficAlertMinutes": 30,
        })
        for body, error in (
            ("inboundListOrder: invalid\n", "inboundListOrder must be one of"),
            ("clientTrafficAlertMB: -1\n", "clientTrafficAlertMB must be at least 0"),
            ("clientTrafficAlertMinutes: -1\n", "clientTrafficAlertMinutes must be at least 0"),
            ("subHwidManualImportOnPage: 'yes'\n", "subHwidManualImportOnPage must be true or false"),
        ):
            with self.subTest(body=body), self.assertRaisesRegex(ValueError, error):
                self.path.write_text(body)
                read_xui_settings(self.path)
