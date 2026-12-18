"""Check role configuration, installed presets and the offline Xray builder."""

import json
import os
import shutil
import tempfile
from copy import deepcopy
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

import yaml

from setup3ui import ASSETS
from setup3ui.config import read_config, validate_config
from setup3ui.deploy.managed import ROLE_STATE_FILE
from setup3ui.interactive import ask_config
from setup3ui.panel.role_state import plan_role, read_role_state, setting_matches, write_role_state
from setup3ui.panel.roles import (
    SYSTEM_RULES, RoleInputs, build_xray_template, load_role_inputs, render_xray_template, rule_digest,
)

BASE = {"domain": "example.org", "email": "ops@example.org"}
MANUAL = {"type": "field", "inboundTag": ["DIRECT3"], "outboundTag": "kz"}
OUTBOUND = {
    "tag": "exit-fixture", "protocol": "vless",
    "settings": {"vnext": [{"address": "exit.example.org", "users": [{"id": "fixture-only-credential"}]}]},
}


class RoleTests(TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.directory = self.root / "installed"
        self.base = json.loads((ASSETS / "xray-default.json").read_text(encoding="utf-8"))

    def write_json(self, name: str, content: object) -> str:
        path = self.root / name
        path.write_text(json.dumps(content), encoding="utf-8")
        return str(path)

    def config(self, role: str, **overrides) -> dict:
        return validate_config(BASE | {"role": role, "install_dir": str(self.directory)} | overrides)

    def transit(self, outbound: dict = OUTBOUND, **overrides) -> dict:
        path = self.write_json("outbound.json", outbound)
        return self.config("transit", transit={"outbound_files": [path]}, **overrides)

    def test_defaults_and_nested_overrides(self) -> None:
        self.assertEqual(validate_config(BASE), validate_config(BASE | {"role": "none"}))
        config = self.config("exit", https="certbot", direct_xhttp=False, nftguard={"allow_cidrs": "192.0.2.7"})
        self.assertEqual(config["https"], "certbot")
        self.assertTrue(config["reality"])
        self.assertFalse(config["direct_xhttp"])
        self.assertTrue(config["nftguard"]["enable_vk_output"])
        self.assertEqual(config["nftguard"]["allow_cidrs"], "192.0.2.7/32")
        self.assertFalse(self.config("transit", transit={"allow_pending_exits": True})["nftguard"]["enable_vk_output"])
        override = self.root / "xui-settings.yml"
        override.write_text("subJsonEnable: false\n", encoding="utf-8")
        panel = self.config("panel", xui_settings_file=str(override), subscription_domain="sub.example.org")
        settings = load_role_inputs(panel).xui_settings
        self.assertEqual(len(settings), 13)
        self.assertNotIn("subDomain", settings)
        self.assertFalse(settings["subJsonEnable"])
        self.assertEqual(settings["subJsonDns"], "")
        self.assertIn("DirectSites", json.loads(settings["subJsonRoutingRules"]))
        self.assertEqual(render_xray_template(panel, load_role_inputs(panel)), self.base)

    def test_invalid_role_config(self) -> None:
        cases = [
            ({"role": "unknown"}, "role must be"),
            ({"subscription_enabled": "false"}, "Unknown config fields: subscription_enabled"),
            ({"panel": {}}, "Unknown config fields: panel"),
            ({"transit": {}}, "transit settings require"),
            ({"role": "exit", "dns_file": "local.json"}, "absolute path"),
            ({"role": "panel", "routing_file": "/routing.json"}, "requires the transit or exit"),
            ({"role": "panel", "reality": True}, "does not support client"),
            ({"xui_settings_file": "settings.yml"}, "absolute path"),
            ({"role": "transit", "transit": []}, "transit must be a mapping"),
            ({"role": "transit"}, "requires outbound files"),
            ({"role": "transit", "transit": {"outbound_files": "file"}}, "must be a list"),
            ({"role": "transit", "transit": {"outbound_files": ["relative.json"]}}, "absolute path"),
            ({"role": "transit", "transit": {"allow_pending_exits": 1}}, "must be true or false"),
            (
                {"role": "transit", "reality": False, "direct_xhttp": False, "transit": {"allow_pending_exits": True}},
                "requires at least one client transport",
            ),
        ]
        for changes, error in cases:
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, error):
                validate_config(BASE | changes)

    def test_installed_profile_and_presets_take_precedence(self) -> None:
        initial = self.config("exit")
        bundled_dns = load_role_inputs(initial).dns
        self.directory.mkdir()
        for name in ("roles", "presets"):
            shutil.copytree(ASSETS / name, self.directory / name)
        (self.directory / "config.yml").write_text(yaml.safe_dump(initial), encoding="utf-8")
        local_profile = self.directory / "roles/exit.yml"
        local_profile.write_text(
            local_profile.read_text(encoding="utf-8").replace(
                "panel_port: 2053", "panel_port: 3000",
            ).replace("presets/exit/dns.json", "presets/exit/local-dns.json"),
            encoding="utf-8",
        )
        override = {"servers": ["192.0.2.53"]}
        (self.directory / "presets/exit/local-dns.json").write_text(json.dumps(override), encoding="utf-8")
        self.assertEqual(self.config("exit")["panel_port"], 3000)
        self.assertEqual(load_role_inputs(initial).dns, override)
        user_path = self.write_json("user-dns.json", bundled_dns)
        self.assertEqual(load_role_inputs(self.config("exit", dns_file=user_path)).dns, bundled_dns)
        self.assertEqual(read_config(self.directory / "config.yml", False, installed=True)["panel_port"], 2053)

    def test_installed_profile_stays_inside_its_asset_root(self) -> None:
        self.directory.mkdir()
        (self.directory / "config.yml").touch()
        profiles = self.directory / "roles"
        profiles.mkdir()
        shutil.copytree(ASSETS / "presets", self.directory / "presets")
        profile = profiles / "exit.yml"
        profile.write_text("[]", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "must be a mapping"):
            self.config("exit")
        for path, error in (("/tmp/routing.json", "relative to"), ("../routing.json", "inside its asset directory")):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, error):
                profile.write_text(yaml.safe_dump({"routing_file": path}), encoding="utf-8")
                load_role_inputs(self.config("exit"))

    def test_bad_json_and_outbounds(self) -> None:
        malformed = self.root / "bad.json"
        for text in ("{", '{"rules":NaN}', '{"rules": [], "rules": []}'):
            with self.subTest(text=text):
                malformed.write_text(text, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "valid JSON"):
                    load_role_inputs(self.config("exit", routing_file=str(malformed)))
        for data, error in (
            ([], "JSON object"),
            ({"rules": {}}, "rules must be a list"),
            ({"rules": [{"outboundTag": "direct"}]}, "effective condition"),
            ({"rules": [{"inboundTag": ["x"]}]}, "one non-empty"),
            ({"domainStrategy": "AsIs", "rules": []}, "IPIfNonMatch"),
        ):
            with self.subTest(data=data), self.assertRaisesRegex(ValueError, error):
                load_role_inputs(self.config("exit", routing_file=self.write_json("routing.json", data)))
        with self.assertRaisesRegex(ValueError, "servers must be a list"):
            load_role_inputs(self.config("exit", dns_file=self.write_json("dns.json", {"servers": {}})))
        with self.assertRaisesRegex(ValueError, r"Could not read transit.outbound_files\[0\]"):
            load_role_inputs(self.config("transit", transit={"outbound_files": [str(self.root / "missing.json")]}))
        with self.assertRaisesRegex(ValueError, "must define an outbound"):
            load_role_inputs(self.transit({"tag": "exit"}))
        with self.assertRaisesRegex(ValueError, "contain an object"):
            load_role_inputs(self.transit(OUTBOUND | {"settings": []}))
        path = self.write_json("first.json", OUTBOUND)
        other = self.write_json("second.json", OUTBOUND)
        with self.assertRaisesRegex(ValueError, "tags must be unique"):
            load_role_inputs(self.config("transit", pinned_exits_enabled=False, transit={"outbound_files": [path, other]}))

    def test_exit_replaces_only_owned_rules_and_keeps_direct3(self) -> None:
        old = {"type": "field", "domain": ["domain:old.example.org"], "outboundTag": "blocked"}
        new = {"type": "field", "domain": ["domain:new.example.org"], "outboundTag": "blocked"}
        second = {"type": "field", "domain": ["domain:other.example.org"], "outboundTag": "direct"}
        config = self.config("exit", routing_file=self.write_json("custom.json", {"rules": [new, second, new]}))
        self.base["outbounds"].append({"tag": "kz", "protocol": "freedom"})
        standard = list(self.base["routing"]["rules"])
        self.base["routing"]["rules"].extend([old, MANUAL])
        self.base["dns"] = {"queryStrategy": "UseIPv4", "servers": ["192.0.2.53"]}
        self.base["fakedns"] = [{"ipPool": "198.18.0.0/15", "poolSize": 32768}]
        inputs = load_role_inputs(config)
        result = build_xray_template(self.base, config, inputs, (), previously_managed={rule_digest(old)})
        self.assertEqual(result["routing"]["rules"], [*standard, new, second, MANUAL])
        self.assertEqual(result["routing"]["domainStrategy"], "IPIfNonMatch")
        expected_outbounds = deepcopy(self.base["outbounds"])
        expected_outbounds[0]["streamSettings"] = {"sockopt": {"domainStrategy": "ForceIPv4v6"}}
        self.assertEqual(result["outbounds"], expected_outbounds)
        for key in ("inbounds", "api", "stats", "policy", "log"):
            self.assertEqual(result[key], self.base[key])
        self.assertEqual(result["fakedns"], self.base["fakedns"])
        self.assertEqual(result["dns"]["queryStrategy"], "UseIPv4")
        self.assertEqual(result["dns"]["servers"], inputs.dns["servers"])
        self.assertIn(old, self.base["routing"]["rules"])
        self.assertEqual(
            build_xray_template(result, config, inputs, (), previously_managed={rule_digest(new), rule_digest(second)}),
            result,
        )

    def test_invalid_routing_targets_and_mandatory_system_rules(self) -> None:
        for target in ("outboundTag", "balancerTag"):
            config = self.config(
                "exit", routing_file=self.write_json(
                    "unknown-target.json", {"rules": [{"domain": ["domain:example.org"], target: "missing"}]},
                ),
            )
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, f"unknown {target}"):
                render_xray_template(config, load_role_inputs(config))
        config = self.config("exit")
        inputs = load_role_inputs(config)
        self.base["outbounds"].reverse()
        with self.assertRaisesRegex(ValueError, "direct as the first"):
            build_xray_template(self.base, config, inputs, ())
        self.base["routing"]["rules"].pop(0)
        with self.assertRaisesRegex(ValueError, "API routing rule"):
            build_xray_template(self.base, config, inputs, ())
        self.base["outbounds"] = [{"tag": "blocked", "protocol": "freedom"}]
        with self.assertRaisesRegex(ValueError, "blocked blackhole"):
            build_xray_template(self.base, config, inputs, ())

    def test_existing_system_rules_keep_their_tags_and_comments(self) -> None:
        api, private, bittorrent = self.base["routing"]["rules"]
        private |= {"ruleTag": "existing-private", "comment": "private network rule", "enabled": True}
        bittorrent |= {"ruleTag": "existing-bittorrent", "comment": "torrent rule"}
        self.base["routing"]["rules"] = [bittorrent, api, private]
        result = build_xray_template(self.base, self.config("exit"), RoleInputs(), ())
        self.assertEqual(result["routing"]["rules"], [api, private, bittorrent])
        self.base["routing"]["rules"].remove(bittorrent)
        result = build_xray_template(self.base, self.config("exit"), RoleInputs(), ())
        self.assertEqual(result["routing"]["rules"], [api, private, SYSTEM_RULES[2]])

    def test_exit_rule_conflicts_and_distinct_matchers(self) -> None:
        manual = {
            "domains": ["domain:b.example.org", "domain:a.example.org"], "source": ["192.0.2.0/24"],
            "outboundTag": "direct", "comment": "fixture-private-note", "webhook": "fixture-webhook-secret",
        }
        role_rule = {
            "domain": ["domain:a.example.org", "domain:b.example.org"], "sourceIP": ["192.0.2.0/24"],
            "outboundTag": "blocked",
        }
        distinct = role_rule | {"inboundTag": ["different"]}
        self.base["routing"]["rules"].append(manual)
        config = self.config("exit", routing_file=self.write_json("rules.json", {"rules": [role_rule, distinct]}))
        inputs = load_role_inputs(config)
        with self.assertRaisesRegex(ValueError, "Conflicting routing rules") as caught:
            build_xray_template(self.base, config, inputs, ())
        message = str(caught.exception)
        summary, before, after = message.splitlines()
        self.assertIn("--force-role-conflicts", summary)
        self.assertEqual(json.loads(before[2:]), manual | {"comment": "[redacted]", "webhook": "[redacted]"})
        self.assertEqual(json.loads(after[2:]), role_rule)
        result = build_xray_template(self.base, config, inputs, (), force_conflicts=True)
        self.assertEqual(result["routing"]["rules"][-2:], [role_rule, distinct])
        self.base["routing"]["rules"][1]["outboundTag"] = "direct"
        with self.assertRaisesRegex(ValueError, "conflicts with a system"):
            build_xray_template(self.base, config, inputs, ())

    def test_transit_preview_adds_actual_terminal_rule_and_redacts_outbound(self) -> None:
        tag = "custom-tcp"
        config = self.transit(reality_tag=tag, direct_xhttp_port=9445, pinned_exits_enabled=False)
        inputs = load_role_inputs(config)
        output = render_xray_template(config, inputs)
        self.assertEqual(output["routing"]["domainStrategy"], "IPOnDemand")
        self.assertEqual(output["routing"]["balancers"][0]["selector"], ["exit-fixture"])
        self.assertEqual(output["routing"]["balancers"][0]["fallbackTag"], "blocked")
        self.assertEqual(output["observatory"]["subjectSelector"], ["exit-fixture"])
        self.assertEqual(output["routing"]["rules"][-1], {
            "type": "field", "inboundTag": [tag, "in-9445-xhttp"], "balancerTag": "proxy",
        })
        self.assertNotIn("fixture-only-credential", json.dumps(output))
        self.assertNotIn("exit.example.org", json.dumps(output))
        self.assertIn("fixture-only-credential", json.dumps(inputs.outbounds))

    def test_pending_and_staged_transit_keep_client_traffic_blocked(self) -> None:
        config = self.config("transit", transit={"allow_pending_exits": True})
        pending = render_xray_template(config, load_role_inputs(config))
        first, blocked, *_ = pending["routing"]["rules"]
        self.assertEqual(first["inboundTag"], ["api"])
        self.assertEqual(blocked["outboundTag"], "blocked")
        self.assertIn("in-8444-tcp", blocked["inboundTag"])
        self.assertNotIn("balancers", pending["routing"])
        self.assertNotIn("dns", pending)

        ready = self.transit()
        inputs = load_role_inputs(ready)
        with self.assertRaisesRegex(ValueError, "unique client inbound tags"):
            build_xray_template(self.base, ready, inputs, ["api"])
        staged = build_xray_template(self.base, ready, inputs, ["tcp", "xhttp"], block_clients=True)
        self.assertEqual(staged["routing"]["rules"][1]["outboundTag"], "blocked")
        self.assertEqual(staged["routing"]["rules"][1]["inboundTag"], ["tcp", "xhttp"])
        self.assertEqual(staged["observatory"]["subjectSelector"], ["exit-fixture"])
        self.assertEqual(staged["dns"], inputs.dns)

    def test_transit_cannot_select_an_unrelated_outbound(self) -> None:
        config = self.transit()
        inputs = load_role_inputs(config)
        self.base["outbounds"].append({"protocol": "freedom", "tag": "exit-fixture-old"})
        with self.assertRaisesRegex(ValueError, "prefixes match an unrelated outbound"):
            build_xray_template(self.base, config, inputs, ["tcp"])
        config = self.transit(OUTBOUND | {"tag": "blocked"})
        with self.assertRaisesRegex(ValueError, "uses a system tag"):
            render_xray_template(config, load_role_inputs(config))

    def test_transit_outbound_and_balancer_conflicts_preserve_unrelated_objects(self) -> None:
        config = self.transit()
        inputs = load_role_inputs(config)
        self.base["outbounds"].append({
            "tag": "exit-fixture", "protocol": "freedom", "settings": {"password": "fixture-outbound-secret"},
        })
        with self.assertRaisesRegex(ValueError, "conflicts with an existing outbound") as caught:
            build_xray_template(self.base, config, inputs, ["tcp"])
        message = str(caught.exception)
        summary, before, after = message.splitlines()
        self.assertIn("--force-role-conflicts", summary)
        self.assertEqual(json.loads(before[2:]), {
            "tag": "exit-fixture", "protocol": "freedom", "settings": "[redacted]",
        })
        self.assertEqual(json.loads(after[2:])["tag"], "exit-fixture")
        self.assertEqual(json.loads(after[2:])["settings"], "[redacted]")
        manual_balancer = {"tag": "other", "selector": ["direct"]}
        self.base["routing"]["balancers"] = [manual_balancer, {"tag": "proxy", "selector": ["direct"]}]
        self.base["observatory"] = {"subjectSelector": ["direct"], "probeInterval": "30s"}
        self.base["outbounds"][-1] = OUTBOUND
        with self.assertRaisesRegex(ValueError, "conflicts with an existing balancer") as caught:
            build_xray_template(self.base, config, inputs, ["tcp"])
        _, before, after = str(caught.exception).splitlines()
        self.assertEqual(json.loads(before[2:])["selector"], ["direct"])
        self.assertEqual(json.loads(after[2:])["selector"], ["exit-fixture"])
        result = build_xray_template(self.base, config, inputs, ["tcp"], force_conflicts=True)
        self.assertEqual(result["routing"]["balancers"][0], manual_balancer)
        self.assertEqual(result["observatory"], {"subjectSelector": ["direct", "exit-fixture"], "probeInterval": "30s"})

    def test_transit_terminal_rule_is_generated_once_and_keeps_last_position(self) -> None:
        old_terminal = {"type": "field", "inboundTag": ["tcp"], "outboundTag": "direct"}
        config = self.transit(routing_file=self.write_json("routing.json", {"rules": [old_terminal]}))
        inputs = load_role_inputs(config)
        with self.assertRaisesRegex(ValueError, "conflicts with the generated"):
            build_xray_template(self.base, config, inputs, ["tcp"])
        result = build_xray_template(self.base, config, inputs, ["tcp"], force_conflicts=True)
        self.assertEqual(result["routing"]["rules"][-1], {
            "type": "field", "inboundTag": ["tcp"], "balancerTag": "proxy",
        })
        self.assertNotIn(old_terminal, result["routing"]["rules"])
        self.assertEqual(build_xray_template(result, config, inputs, ["tcp"], force_conflicts=True), result)

    def test_wizard_uses_same_defaults_and_preserves_explicit_settings(self) -> None:
        preset = {
            "install_dir": str(self.directory), "subscription_domain": "sub.example.org",
            "https": "certbot", "nftguard": {"allow_cidrs": "192.0.2.8"},
        }
        with (
            patch.dict(os.environ, {"SUDO_USER": "fixture"}, clear=True),
            patch("builtins.input", side_effect=["panel", "example.org", "ops@example.org", "n", "-"]) as prompt,
        ):
            wizard = validate_config(ask_config(preset, choose_sni=False, select_role=True))
        self.assertEqual(wizard, self.config(
            "panel", https="certbot", subscription_domain="sub.example.org", nftguard={"allow_cidrs": "192.0.2.8"},
        ))
        self.assertNotIn("HTTPS with", str(prompt.call_args_list))
        self.assertNotIn("Panel port", str(prompt.call_args_list))
        self.assertNotIn("Use TCP REALITY", str(prompt.call_args_list))

    def test_wizard_transit_accepts_an_absolute_path_with_spaces(self) -> None:
        path = self.write_json("one exit.json", OUTBOUND)
        defaults = BASE | {"install_dir": str(self.directory), "direct_xhttp_path": "/", "nftguard": {
            "dry_run": False, "allow_cidrs": "", "allow_cidrs6": "",
        }}
        with (
            patch.dict(os.environ, {"SUDO_USER": "fixture"}, clear=True),
            patch("builtins.input", side_effect=["transit", json.dumps(path), ""]),
        ):
            wizard = validate_config(ask_config(defaults, select_role=True, choose_sni=False))
        self.assertEqual(wizard, self.config("transit", transit={"outbound_files": [path]}))
        self.assertEqual(load_role_inputs(wizard).outbounds, [OUTBOUND])

    def test_wizard_transit_needs_explicit_pending_consent(self) -> None:
        defaults = BASE | {"install_dir": str(self.directory), "direct_xhttp_path": "/", "nftguard": {
            "dry_run": False, "allow_cidrs": "", "allow_cidrs6": "",
        }}
        for reply in ("", "y"):
            with (
                self.subTest(reply=reply),
                patch.dict(os.environ, {"SUDO_USER": "fixture"}, clear=True),
                patch("builtins.input", side_effect=["transit", "", reply, ""]),
            ):
                wizard = ask_config(defaults, select_role=True, choose_sni=False)
                if reply:
                    self.assertEqual(validate_config(wizard), self.config("transit", transit={"allow_pending_exits": True}))
                else:
                    with self.assertRaisesRegex(ValueError, "requires outbound files"):
                        validate_config(wizard)

    def test_role_state_rejects_corrupt_files_and_invalid_fingerprints(self) -> None:
        self.directory.mkdir()
        path = self.directory / ROLE_STATE_FILE
        self.assertEqual(read_role_state(self.directory, "exit"), {})
        state = {"version": 1, "role": "exit", "objects": {"setting/subEnable": "a" * 64}, "files": {}}
        write_role_state(self.directory, state)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(read_role_state(self.directory, "exit"), state)
        invalid_states = (
            "{", "[]", {"version": True}, {"version": 2}, {"role": "transit"}, {"transitPhase": "unknown"},
            {"objects": []}, {"files": {"key": 42}}, {"files": {"key": "ABCD"}},
            {"manualOrder": {}}, {"borrowedRules": ["not-a-hash"]},
        )
        for value in invalid_states:
            with self.subTest(value=value):
                path.write_text(json.dumps(state | value) if isinstance(value, dict) else value)
                with self.assertRaisesRegex(ValueError, "role state is invalid"):
                    read_role_state(self.directory, "exit")

    def test_reapplying_managed_dns_removes_only_old_owned_fields(self) -> None:
        old = {"servers": ["192.0.2.53"], "hosts": {"full:old.example.org": "192.0.2.22"}, "disableCache": True}
        file = self.write_json("role-dns.json", old)
        config = self.config("exit", dns_file=file)
        current_settings = {"subEnable": True}
        initial = plan_role(config, load_role_inputs(config), self.base, current_settings, {}, fresh=True)
        current = deepcopy(initial.template)
        current["dns"]["hosts"]["full:manual~/.example.org"] = "192.0.2.24"
        self.write_json("role-dns.json", {"servers": ["192.0.2.54"]})
        plan = plan_role(config, load_role_inputs(config), current, current_settings, initial.state)
        self.assertEqual(plan.template["dns"], {
            "servers": ["192.0.2.54"], "hosts": {"full:manual~/.example.org": "192.0.2.24"},
        })
        self.assertEqual(current["dns"]["hosts"]["full:old.example.org"], "192.0.2.22")
        without_manual = plan_role(config, load_role_inputs(config), initial.template, current_settings, initial.state)
        self.assertEqual(without_manual.template["dns"], {"servers": ["192.0.2.54"]})
        current["dns"]["hosts"]["full:old.example.org"] = "192.0.2.23"
        with self.assertRaisesRegex(ValueError, "dns/hosts/full:old"):
            plan_role(config, load_role_inputs(config), current, current_settings, initial.state)
        del current["dns"]["hosts"]
        already_removed = plan_role(config, load_role_inputs(config), current, current_settings, initial.state)
        self.assertEqual(already_removed.template["dns"], {"servers": ["192.0.2.54"]})

    def test_panel_subscription_uri_is_validated_and_preserves_manual_custom_url(self) -> None:
        config = self.config("panel", https="certbot", subscription_domain="subscriber.example.org")
        inputs = load_role_inputs(config)
        current_settings = {"subJsonURI": "", "subEnable": True, "subJsonPath": "/profile/"}
        plan = plan_role(config, inputs, self.base, current_settings, {}, fresh=True)
        self.assertEqual(plan.settings["subJsonURI"], "https://subscriber.example.org:2096/profile/")
        custom_url = "https://existing.example.org/profiles/"
        manual = plan_role(config, inputs, self.base, current_settings | {"subJsonURI": custom_url}, {}, fresh=True)
        self.assertNotIn("subJsonURI", manual.settings)
        for path in (["not a string"], "missing-prefix/", "/missing-suffix"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "invalid JSON subscription path"):
                plan_role(config, inputs, self.base, current_settings | {"subJsonPath": path}, {}, fresh=True)
        self.assertTrue(setting_matches("subJsonDns", '{"servers" : ["192.0.2.53"] }', '{"servers":["192.0.2.53"]}'))
        self.assertFalse(setting_matches("subJsonDns", "{", '{"servers":[]}'))

    def test_exit_direct_force_ipv4v6_and_drift_detection(self) -> None:
        config = self.config("exit")
        inputs = load_role_inputs(config)
        # Seamless upgrade from an existing exit direct without sockopt.domainStrategy.
        existing_exit = deepcopy(self.base)
        existing_exit["routing"]["domainStrategy"] = "IPIfNonMatch"
        plan = plan_role(config, inputs, existing_exit, {"subEnable": True}, {}, fresh=False)
        self.assertEqual(
            plan.template["outbounds"][0]["streamSettings"]["sockopt"]["domainStrategy"],
            "ForceIPv4v6",
        )
        self.assertEqual(
            plan.template["outbounds"][0]["settings"]["finalRules"],
            self.base["outbounds"][0]["settings"]["finalRules"],
        )
        # Drift conflict if direct already had a custom domainStrategy before apply.
        customized = deepcopy(existing_exit)
        customized["outbounds"][0]["streamSettings"] = {"sockopt": {"domainStrategy": "UseIPv6"}}
        with self.assertRaisesRegex(ValueError, "outbounds/direct/streamSettings/sockopt/domainStrategy"):
            plan_role(config, inputs, customized, {"subEnable": True}, {}, fresh=False)
        forced = plan_role(config, inputs, customized, {"subEnable": True}, {}, force=True)
        self.assertEqual(forced.template["outbounds"][0]["streamSettings"]["sockopt"]["domainStrategy"], "ForceIPv4v6")
        # Idempotent on re-run and detects post-apply edit.
        clean = plan_role(config, inputs, plan.template, {"subEnable": True}, plan.state)
        self.assertEqual(clean.template["outbounds"][0], plan.template["outbounds"][0])
        drifted = deepcopy(plan.template)
        drifted["outbounds"][0]["streamSettings"]["sockopt"]["domainStrategy"] = "AsIs"
        with self.assertRaisesRegex(ValueError, "outbounds/direct/streamSettings/sockopt/domainStrategy"):
            plan_role(config, inputs, drifted, {"subEnable": True}, plan.state)
        # Rejects non-freedom direct outbound.
        bad = deepcopy(self.base)
        bad["outbounds"][0]["protocol"] = "blackhole"
        with self.assertRaisesRegex(ValueError, "freedom direct outbound"):
            build_xray_template(bad, config, inputs, ())
