"""Tests for Cloudflare WARP exit outbound and AUTO WARP transit route (F-004)."""

import json
import os
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import MagicMock, patch

import yaml

from setup3ui import ASSETS
from setup3ui.config import port_plan, validate_config
from setup3ui.deploy import caddy, reconfigure
from setup3ui.deploy.role_apply import _redact, prepare_role, render_live_role
from setup3ui.panel.managed_inbounds import panel_host_changes
from setup3ui.panel.role_state import WARP_OUTBOUND_KEY, plan_role
from setup3ui.panel.roles import (
    EXIT_WARP_ROUTE_TAG,
    TRANSIT_WARP_BLOCK_TAG,
    TRANSIT_WARP_ROUTE_TAG,
    TRANSIT_WARP_RU_BLOCKED_TAG,
    build_xray_template,
    load_role_inputs,
    render_xray_template,
)
from setup3ui.panel.warp import (
    DEFAULT_WARP_ENDPOINT,
    WARP_CONFIG,
    WARP_DATA,
    WARP_REG,
    placeholder_warp_outbound,
    provision_warp_outbound,
    read_warp_outbound_file,
    validate_warp_endpoint,
)


class WarpTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.base = json.loads((ASSETS / "xray-default.json").read_text(encoding="utf-8"))
        self.outbound_file = self.root / "warp.json"
        self.warp_json = {
            "tag": "custom",
            "protocol": "wireguard",
            "settings": {
                "secretKey": "secret-wg-private-key-value",
                "address": ["172.16.0.2/32", "2606:4700:110::2/128"],
                "reserved": [12, 34, 56],
                "peers": [{"publicKey": "peer-public-key-value", "endpoint": "engage.cloudflareclient.com:2408"}],
            },
        }
        self.outbound_file.write_text(json.dumps(self.warp_json), encoding="utf-8")
        os.chmod(self.outbound_file, 0o600)

        self.exit_outbound = self.root / "ru1-transit.json"
        self.exit_outbound.write_text(
            json.dumps({"tag": "ru1-transit", "protocol": "vless", "settings": {"vnext": []}}),
            encoding="utf-8",
        )
        self.warp_exit_outbound = self.root / "ru1-warp.json"
        self.warp_exit_outbound.write_text(
            json.dumps({"tag": "ru1-warp", "protocol": "vless", "settings": {"vnext": []}}),
            encoding="utf-8",
        )

    def _exit_cfg(self, **overrides) -> dict:
        return validate_config({
            "role": "exit",
            "domain": "en1.example.org",
            "email": "ops@example.org",
            "install_dir": str(self.root / "en1"),
            **overrides,
        })

    def _transit_cfg(self, **overrides) -> dict:
        return validate_config({
            "role": "transit",
            "domain": "ru1.example.org",
            "email": "ops@example.org",
            "install_dir": str(self.root / "ru1"),
            "transit": {
                "outbound_files": [str(self.exit_outbound)],
                "warp_outbound_files": [str(self.warp_exit_outbound)],
            },
            **overrides,
        })

    def test_config_validation_for_exit_and_transit_warp(self) -> None:
        cfg = self._exit_cfg()
        self.assertTrue(cfg["warp"])
        self.assertEqual(cfg["warp_endpoint"], DEFAULT_WARP_ENDPOINT)
        self.assertEqual(cfg["warp_exit_client"]["name"], "warp-en1")
        self.assertEqual(cfg["warp_exit_client"]["export_outbound"], "warp-en1.json")

        disabled = self._exit_cfg(warp=False)
        self.assertFalse(disabled["warp"])
        self.assertFalse(disabled["warp_exit_client"])

        tcfg = self._transit_cfg()
        self.assertTrue(tcfg["warp_inbound"])
        self.assertEqual(tcfg["warp_domain"], "warp.ru1.example.org")
        self.assertEqual(tcfg["warp_backend_port"], 8445)
        self.assertEqual(tcfg["warp_local_target_port"], 9444)
        self.assertEqual(port_plan(tcfg)["WARP TCP REALITY"], 8445)
        self.assertEqual(port_plan(tcfg)["WARP local target"], 9444)

        errors = [
            ({"role": "panel", "domain": "p.example.org", "email": "ops@example.org", "warp": True}, "requires the exit"),
            ({"role": "exit", "domain": "e.example.org", "email": "ops@example.org", "warp_inbound": True}, "requires the transit"),
            ({"role": "exit", "domain": "e.example.org", "email": "ops@example.org", "warp": False, "warp_outbound_file": str(self.outbound_file)}, "requires warp: true"),
            ({"role": "exit", "domain": "e.example.org", "email": "ops@example.org", "warp_endpoint": "bad"}, "host:port"),
            ({"role": "exit", "domain": "e.example.org", "email": "ops@example.org", "warp_exit_client": {"name": "transit-e", "inbounds": "all", "export_inbound": "auto", "export_outbound": "other.json"}}, "must be different"),
            ({"role": "exit", "domain": "e.example.org", "email": "ops@example.org", "warp_exit_client": {"name": "other", "inbounds": "all", "export_inbound": "auto", "export_outbound": "transit-e.json"}}, "must be different"),
            ({"role": "transit", "domain": "r.example.org", "email": "ops@example.org", "warp_inbound": False, "transit": {"outbound_files": [str(self.exit_outbound)], "warp_outbound_files": [str(self.warp_exit_outbound)]}}, "requires warp_inbound: true"),
            ({"role": "transit", "domain": "r.example.org", "email": "ops@example.org", "warp_backend_port": 8445, "transit": {"outbound_files": [str(self.exit_outbound)]}}, "requires warp_inbound: true"),
            ({"role": "transit", "domain": "r.example.org", "email": "ops@example.org", "https": "certbot", "warp_inbound": True, "transit": {"allow_pending_exits": True}}, "requires role: transit with https: caddy"),
            ({"role": "transit", "domain": "r.example.org", "email": "ops@example.org", "warp_inbound": True, "warp_domain": "r.example.org", "transit": {"allow_pending_exits": True}}, "warp_domain must differ"),
            ({"role": "transit", "domain": "r.example.org", "email": "ops@example.org", "warp_inbound": True, "warp_backend_port": 8444, "transit": {"allow_pending_exits": True}}, "Port 8444 is assigned"),
        ]
        for raw, pattern in errors:
            with self.subTest(pattern=pattern), self.assertRaisesRegex(ValueError, pattern):
                validate_config(raw)

        self.assertEqual(validate_warp_endpoint("[2001:db8::1]:2408"), "[2001:db8::1]:2408")

    def test_warp_outbound_file_security_and_no_api_calls(self) -> None:
        os.chmod(self.outbound_file, 0o644)
        with self.assertRaisesRegex(ValueError, "0600"):
            read_warp_outbound_file(self.outbound_file, DEFAULT_WARP_ENDPOINT)
        os.chmod(self.outbound_file, 0o600)

        link = self.root / "link.json"
        link.symlink_to(self.outbound_file)
        with self.assertRaisesRegex(ValueError, "Could not open"):
            read_warp_outbound_file(link, DEFAULT_WARP_ENDPOINT)

        api = MagicMock()
        cfg = self._exit_cfg(warp_outbound_file=str(self.outbound_file))
        outbound = provision_warp_outbound(api, cfg, self.root)
        self.assertEqual(outbound["tag"], "warp")
        self.assertEqual(outbound["targetStrategy"], "ForceIPv4v6")
        self.assertEqual(outbound["streamSettings"]["sockopt"]["domainStrategy"], "ForceIPv4v6")
        self.assertEqual(outbound["settings"]["reserved"], [12, 34, 56])
        self.assertTrue(outbound["settings"]["noKernelTun"])
        api.call.assert_not_called()

    def test_warp_auto_registration_reuse_and_error_hint(self) -> None:
        cfg = self._exit_cfg()
        api = MagicMock()
        existing = deepcopy(self.base)
        existing["outbounds"].append(placeholder_warp_outbound())
        reused = provision_warp_outbound(api, cfg, self.root, existing_template=existing)
        self.assertEqual(reused["tag"], "warp")
        api.call.assert_not_called()

        # Saved warp/data + warp/config reuse (including 3x-ui 3.12.0 nested config wrapper).
        api.call.side_effect = [
            json.dumps({"private_key": "saved-priv-key"}),
            json.dumps({
                "config": {
                    "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110::2"}},
                    "peers": [{"public_key": "cf-pub-key"}],
                    "client_id": "AQID",
                }
            }),
        ]
        loaded = provision_warp_outbound(api, cfg, self.root)
        self.assertEqual(loaded["settings"]["secretKey"], "saved-priv-key")
        self.assertEqual(loaded["settings"]["reserved"], [1, 2, 3])
        self.assertEqual(api.call.call_args_list[0].args[0], WARP_DATA)
        self.assertEqual(api.call.call_args_list[1].args[0], WARP_CONFIG)

        # Fresh registration via xray wg + warp/reg (form=True).
        api.call.reset_mock()
        api.call.side_effect = [
            "",
            json.dumps({
                "data": {"private_key": "new-priv"},
                "config": {
                    "interface": {"addresses": {"v4": "172.16.0.3", "v6": "2606:4700:110::3"}},
                    "peers": [{"public_key": "cf-pub-2"}],
                    "client_id": "BAUG",
                },
            }),
        ]
        with patch("setup3ui.panel.warp.generate_wg_keypair", return_value=("new-priv", "new-pub")):
            registered = provision_warp_outbound(api, cfg, self.root)
        self.assertEqual(registered["settings"]["secretKey"], "new-priv")
        self.assertEqual(registered["settings"]["reserved"], [4, 5, 6])
        self.assertEqual(api.call.call_args_list[1].args[0], WARP_REG)
        self.assertEqual(api.call.call_args_list[1].kwargs["form"], True)

        # Failure includes actionable hint.
        api.call.reset_mock()
        api.call.side_effect = ValueError("Cloudflare 429")
        with self.assertRaisesRegex(ValueError, r"warp_outbound_file.*wgcf.*warp: false"):
            provision_warp_outbound(api, cfg, self.root)

    def test_xray_template_rules_redaction_and_prefix_check(self) -> None:
        exit_cfg = self._exit_cfg(warp_outbound_file=str(self.outbound_file))
        inputs = load_role_inputs(exit_cfg)
        tpl = build_xray_template(self.base, exit_cfg, inputs, ())
        self.assertEqual([o["tag"] for o in tpl["outbounds"][:2]], ["direct", "warp"])
        rules = tpl["routing"]["rules"]
        self.assertEqual(rules[-1]["ruleTag"], EXIT_WARP_ROUTE_TAG)
        self.assertEqual(rules[-1]["user"], ["warp-en1"])
        self.assertEqual(rules[-1]["outboundTag"], "warp")
        # System & RU blocks appear before WARP user rule.
        private_idx = next(i for i, r in enumerate(rules) if r.get("ip") == ["geoip:private"])
        self.assertLess(private_idx, len(rules) - 1)

        rendered = json.dumps(render_xray_template(self._exit_cfg(), load_role_inputs(self._exit_cfg())))
        self.assertIn("warp", rendered)
        self.assertNotIn("secret-wg-private-key-value", rendered)
        redacted = _redact({"settings": {"secretKey": "k", "reserved": [1, 2, 3], "mtu": 1280}})
        self.assertEqual(redacted["settings"]["secretKey"], "[redacted]")
        self.assertEqual(redacted["settings"]["reserved"], "[redacted]")
        self.assertEqual(redacted["settings"]["mtu"], 1280)

        # Transit routing: proxy + proxy-warp + ru-blocked for AUTO WARP before proxy ru-blocked.
        tcfg = self._transit_cfg()
        tinputs = load_role_inputs(tcfg)
        ttpl = build_xray_template(self.base, tcfg, tinputs, ["in-8444-tcp", "in-8443-xhttp", "in-8445-tcp-warp"])
        balancers = {b["tag"]: b for b in ttpl["routing"]["balancers"]}
        self.assertEqual(balancers["proxy"]["selector"], ["ru1-transit"])
        self.assertEqual(balancers["proxy-warp"]["selector"], ["ru1-warp"])
        trules = ttpl["routing"]["rules"]
        warp_ru_idx = next(i for i, r in enumerate(trules) if r.get("ruleTag") == TRANSIT_WARP_RU_BLOCKED_TAG)
        proxy_ru_idx = next(i for i, r in enumerate(trules) if r.get("balancerTag") == "proxy" and "domain" in r)
        self.assertLess(warp_ru_idx, proxy_ru_idx)
        self.assertEqual(trules[warp_ru_idx]["balancerTag"], "proxy-warp")
        self.assertEqual(trules[-1]["ruleTag"], TRANSIT_WARP_ROUTE_TAG)

        # Fail-closed block when warp_inbound: true without warp_outbound_files.
        pending_tcfg = self._transit_cfg(
            warp_inbound=True,
            transit={"outbound_files": [str(self.exit_outbound)], "warp_outbound_files": []},
        )
        pending_tpl = build_xray_template(
            self.base, pending_tcfg, load_role_inputs(pending_tcfg),
            ["in-8444-tcp", "in-8443-xhttp", "in-8445-tcp-warp"],
        )
        self.assertTrue(any(r.get("ruleTag") == TRANSIT_WARP_BLOCK_TAG and r.get("outboundTag") == "blocked" for r in pending_tpl["routing"]["rules"]))

        # Prefix overlap rejected.
        bad_warp = self.root / "ru1-transit-warp.json"
        bad_warp.write_text(json.dumps({"tag": "ru1-transit-warp", "protocol": "vless", "settings": {"vnext": []}}))
        overlap_cfg = self._transit_cfg(transit={"outbound_files": [str(self.exit_outbound)], "warp_outbound_files": [str(bad_warp)]})
        with self.assertRaisesRegex(ValueError, "must not share a prefix"):
            build_xray_template(self.base, overlap_cfg, load_role_inputs(overlap_cfg), ["in-8444-tcp", "in-8445-tcp-warp"])

    def test_exit_role_state_removes_warp_when_disabled(self) -> None:
        enabled = self._exit_cfg(warp_outbound_file=str(self.outbound_file))
        initial = plan_role(enabled, load_role_inputs(enabled), self.base, {"subEnable": True}, {}, fresh=True)
        self.assertIn(WARP_OUTBOUND_KEY, initial.state["objects"])

        disabled = self._exit_cfg(warp=False)
        removed = plan_role(disabled, load_role_inputs(disabled), initial.template, {"subEnable": True}, initial.state)
        self.assertNotIn("warp", [o["tag"] for o in removed.template["outbounds"]])
        self.assertNotIn(EXIT_WARP_ROUTE_TAG, [r.get("ruleTag") for r in removed.template["routing"]["rules"]])

    def test_caddy_and_subscription_hosts_with_warp(self) -> None:
        tcfg = self._transit_cfg()
        rendered = caddy.render_caddy(tcfg)
        self.assertIn("@reality_warp tls sni warp.ru1.example.org", rendered)
        self.assertIn("proxy tcp/127.0.0.1:8445", rendered)
        self.assertIn("servers 127.0.0.1:9444 {", rendered)
        self.assertIn("https://warp.ru1.example.org:9444 {", rendered)

        staged = caddy.render_caddy(
            self._transit_cfg(transit={"outbound_files": [str(self.exit_outbound)]}),
            staging_warp_local_target=("warp.ru1.example.org", 9444),
        )
        self.assertNotIn("@reality_warp", staged)
        self.assertIn("https://warp.ru1.example.org:9444 {", staged)

        panel_cfg = validate_config({
            "role": "panel",
            "domain": "example.org",
            "email": "ops@example.org",
            "subscription_hosts": [{
                "node": "RU1", "address": "ru1.example.org",
                "tcp_inbound_port": 8444, "tcp_port": 443, "xhttp_port": 8443,
                "warp_inbound_port": 8445, "warp_port": 443,
            }],
        })
        api = MagicMock()
        api.call.side_effect = [
            [{"id": 3, "name": "RU1", "transitive": False}],
            [
                {"id": 5, "nodeId": 3, "port": 8444, "protocol": "vless", "tag": "in-8444-tcp", "streamSettings": '{"network":"tcp","security":"reality"}'},
                {"id": 6, "nodeId": 3, "port": 8443, "protocol": "vless", "tag": "in-8443-xhttp", "streamSettings": '{"network":"xhttp","security":"reality"}'},
                {"id": 7, "nodeId": 3, "port": 8445, "protocol": "vless", "tag": "in-8445-tcp-warp", "streamSettings": '{"network":"tcp","security":"reality"}'},
            ],
            [], [], [],
        ]
        changes = panel_host_changes(api, panel_cfg)
        self.assertEqual(len(changes), 3)
        self.assertEqual(changes[2][1]["inboundIds"], [7])
        self.assertEqual(changes[2][1]["port"], 443)

    def test_warp_validation_file_and_api_errors(self) -> None:
        from setup3ui.panel.warp import normalize_warp_outbound, provision_warp_outbound

        for bad_ep in ("no-port", "host:0", "host:70000", "[bad-ipv6]:2408", "bad host:2408", "not_a_domain:2408"):
            with self.subTest(bad_ep=bad_ep), self.assertRaises(ValueError):
                validate_warp_endpoint(bad_ep)
        self.assertEqual(validate_warp_endpoint("2001:db8::1:2408"), "[2001:db8::1]:2408")
        self.assertEqual(validate_warp_endpoint("192.0.2.1:2408"), "192.0.2.1:2408")

        for bad_ob in (
            {"protocol": "vless"},
            {"protocol": "wireguard"},
            {"protocol": "wireguard", "settings": {}},
            {"protocol": "wireguard", "settings": {"secretKey": "k", "address": []}},
            {"protocol": "wireguard", "settings": {"secretKey": "k", "address": ["bad-cidr"]}},
            {"protocol": "wireguard", "settings": {"secretKey": "k", "address": ["172.16.0.2/32"], "peers": []}},
            {"protocol": "wireguard", "settings": {"secretKey": "k", "address": ["172.16.0.2/32"], "peers": [{}]}},
            {"protocol": "wireguard", "settings": {"secretKey": "k", "address": ["172.16.0.2/32"], "peers": [{"publicKey": "p"}], "reserved": [1, 2]}},
        ):
            with self.subTest(bad_ob=bad_ob), self.assertRaises(ValueError):
                normalize_warp_outbound(bad_ob, DEFAULT_WARP_ENDPOINT)

        # File errors: missing, non-object JSON, invalid JSON, oversized
        with self.assertRaisesRegex(ValueError, "Could not open"):
            read_warp_outbound_file(self.root / "missing.json", DEFAULT_WARP_ENDPOINT)
        bad_json = self.root / "bad.json"
        bad_json.write_text("{", encoding="utf-8")
        bad_json.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "valid JSON"):
            read_warp_outbound_file(bad_json, DEFAULT_WARP_ENDPOINT)
        arr_json = self.root / "arr.json"
        arr_json.write_text("[]", encoding="utf-8")
        arr_json.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "JSON object"):
            read_warp_outbound_file(arr_json, DEFAULT_WARP_ENDPOINT)

        # provision_warp_outbound reuses existing template warp outbound
        existing_tpl = {
            "outbounds": [{
                "tag": "warp",
                "protocol": "wireguard",
                "settings": {"secretKey": "k", "address": ["172.16.0.2/32"], "peers": [{"publicKey": "p", "endpoint": "192.0.2.1:2408"}]},
            }],
        }
        reused = provision_warp_outbound(MagicMock(), {"warp_endpoint": "192.0.2.2:2408"}, self.root, existing_template=existing_tpl)
        self.assertEqual(reused["settings"]["peers"][0]["endpoint"], "192.0.2.2:2408")

        # provision_warp_outbound handles saved WARP data and malformed API responses
        api = MagicMock()
        api.call.side_effect = [
            json.dumps({"private_key": "k-priv"}),
            json.dumps({
                "interface": {"addresses": {"v4": "172.16.0.2", "v6": "fd00::2"}},
                "peers": [{"public_key": "k-pub"}],
                "client_id": "AQID",
            }),
        ]
        saved_res = provision_warp_outbound(api, {}, self.root)
        self.assertEqual(saved_res["settings"]["reserved"], [1, 2, 3])

        api_err = MagicMock()
        api_err.call.side_effect = OSError("down")
        with self.assertRaisesRegex(ValueError, "Could not auto-register Cloudflare WARP"):
            provision_warp_outbound(api_err, {}, self.root)

    def test_warp_keypair_decode_and_fallback_branches(self) -> None:
        from subprocess import CompletedProcess
        from setup3ui.panel import warp

        big = self.root / "big.json"
        big.write_bytes(b"{" + b" " * 1_048_577)
        big.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "too large"):
            read_warp_outbound_file(big, DEFAULT_WARP_ENDPOINT)

        priv = "A" * 43 + "="
        pub = "B" * 43 + "="
        with patch.object(warp, "compose", return_value=CompletedProcess(["docker"], 0, stdout=f"PrivateKey: {priv}\nPassword (PublicKey): {pub}\n")):
            self.assertEqual(warp.generate_wg_keypair(self.root), (priv, pub))
        with (
            patch.object(warp, "compose", return_value=CompletedProcess(["docker"], 0, stdout="invalid\n")),
            self.assertRaisesRegex(ValueError, "usable WireGuard keypair"),
        ):
            warp.generate_wg_keypair(self.root)

        self.assertEqual(warp._decode_json_obj("   ", "test"), {})
        with self.assertRaisesRegex(ValueError, "invalid JSON"):
            warp._decode_json_obj("{", "test")
        with self.assertRaisesRegex(ValueError, "did not return an object"):
            warp._decode_json_obj([1], "test")

        with self.assertRaisesRegex(ValueError, "did not include client_id"):
            warp._reserved_from_client_id("")
        with self.assertRaisesRegex(ValueError, "not valid base64"):
            warp._reserved_from_client_id("!!!")
        with self.assertRaisesRegex(ValueError, "decode to 3 bytes"):
            warp._reserved_from_client_id("YWI=")

        with self.assertRaisesRegex(ValueError, "interface addresses"):
            warp._outbound_from_warp_config(priv, {}, DEFAULT_WARP_ENDPOINT)
        with self.assertRaisesRegex(ValueError, "peer details"):
            warp._outbound_from_warp_config(priv, {"interface": {"addresses": {"v4": "172.16.0.2"}}}, DEFAULT_WARP_ENDPOINT)
        with self.assertRaisesRegex(ValueError, "peer public_key"):
            warp._outbound_from_warp_config(
                priv,
                {"interface": {"addresses": {"v6": "fd00::2"}}, "peers": [{}]},
                DEFAULT_WARP_ENDPOINT,
            )

        # Invalid existing WARP outbound falls back to auto-registration; missing config raises ValueError
        bad_tpl = {"outbounds": [{"tag": "warp", "protocol": "wireguard", "settings": {}}]}
        api = MagicMock()
        api.call.side_effect = [json.dumps({}), json.dumps({"success": True})]
        with (
            patch.object(warp, "generate_wg_keypair", return_value=(priv, pub)),
            self.assertRaisesRegex(ValueError, "did not return WARP registration config"),
        ):
            warp.provision_warp_outbound(api, {}, self.root, existing_template=bad_tpl)
