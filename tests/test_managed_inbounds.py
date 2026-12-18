"""Check host repair, flag fallback and tag reference updates."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from setup3ui.config import validate_config
from setup3ui.host import geo
from setup3ui.panel import inbounds
from setup3ui.panel.managed_inbounds import listener, panel_host_changes, retag_template


class ManagedInboundTests(TestCase):
    def test_flag_is_independent_of_role_and_reused_for_an_operation(self) -> None:
        config = {"role": "none", "domain": "example.org", "install_dir": "/tmp"}
        flags: dict[str, str] = {}
        with patch.object(inbounds, "country_flag", return_value="🇩🇰") as flag:
            self.assertEqual(inbounds.inbound_remark(config, "TCP", flags), "TCP")
            self.assertEqual(inbounds.inbound_remark(config, "#FLAG DIRECT", flags), "🇩🇰 DIRECT")
            self.assertEqual(inbounds.inbound_remark(config, "#FLAG XHTTP", flags), "🇩🇰 XHTTP")
        flag.assert_called_once_with("example.org", Path("/tmp"))

    def test_provider_fallback_and_same_address_cache(self) -> None:
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *_errors):
                pass

            def read(self, _limit):
                return b'{"ip":"8.8.8.8","country_code":"DK"}'

        with TemporaryDirectory() as temporary, patch.object(geo, "_public_address", return_value="8.8.8.8") as ip:
            directory = Path(temporary)
            with patch.object(geo, "urlopen", side_effect=[TimeoutError(), Response()]) as request:
                self.assertEqual(geo.country_flag("example.org", directory), "🇩🇰")
            self.assertIn("api.country.is", request.call_args_list[0].args[0])
            self.assertIn("ipwho.is", request.call_args_list[1].args[0])
            with patch.object(geo, "urlopen", side_effect=OSError):
                self.assertEqual(geo.country_flag("example.org", directory), "🇩🇰")
                ip.return_value = "8.8.4.4"
                self.assertEqual(geo.country_flag("example.org", directory), "🌐")

    def test_public_address_prefers_ipv4_over_ipv6(self) -> None:
        with patch.object(
            geo.socket,
            "getaddrinfo",
            return_value=[
                (0, 0, 0, "", ("2a0c:5d00:3006::1", 0, 0, 0)),
                (0, 0, 0, "", ("10.0.0.1", 0)),
                (0, 0, 0, "", ("185.174.136.135", 0)),
            ],
        ):
            self.assertEqual(geo._public_address("en3.example.org"), "185.174.136.135")
        with patch.object(
            geo.socket,
            "getaddrinfo",
            return_value=[(0, 0, 0, "", ("2a0c:5d00:3006::1", 0, 0, 0))],
        ):
            self.assertEqual(geo._public_address("en3.example.org"), "2a0c:5d00:3006::1")

    def test_panel_uses_adopted_tcp_host_and_adds_xhttp_once(self) -> None:
        tcp = {"id": 11, "nodeId": 2, "tag": "n2-in-8444-tcp", "port": 8444, "protocol": "vless",
               "streamSettings": {"network": "tcp", "security": "reality"}}
        xhttp = tcp | {"id": 12, "port": 8443, "tag": "n2-in-8443-tcp",
                       "streamSettings": {"network": "xhttp", "security": "reality"}}
        known = {
            "panel/api/nodes/list": [{"id": 2, "name": "RU1"}],
            "panel/api/inbounds/list": [tcp, xhttp],
            "panel/api/hosts/byInbound/11": [{
                "groupId": "tcp", "inboundIds": [11], "hosts": ["ru1.example.org"], "port": 443,
                "remark": "ru1", "isDisabled": False,
            }],
            "panel/api/hosts/byInbound/12": None,
        }

        def request(endpoint, body=None, **_kwargs):
            if endpoint == "panel/api/hosts/add":
                address, = body["hosts"]
                group = body | {"groupId": "xhttp", "hosts": [f"{address}:{body['port']}"]}
                known["panel/api/hosts/byInbound/12"] = [group]
                return None
            return known[endpoint]

        api = Mock()
        api.call.side_effect = request
        config = validate_config({
            "role": "panel", "domain": "example.org", "email": "ops@example.org",
            "subscription_hosts": [{"node": "RU1", "address": "ru1.example.org"}],
        })
        change, = panel_host_changes(api, config)
        self.assertEqual(change[1]["remark"], "ru1")
        self.assertEqual(json.loads(change[1]["muxParams"]), {"enabled": False})
        inbounds.write_host(api, change)
        self.assertEqual(panel_host_changes(api, config), [])
        before_calls = api.call.call_count
        self.assertEqual(panel_host_changes(api, config, node_name="EN1"), [])
        self.assertEqual(api.call.call_count, before_calls)
        with self.assertRaisesRegex(ValueError, "Expected one VLESS"):
            listener([tcp], 8444, "tcp", "reality", node=3)

    def test_retagged_template_updates_routes_and_loopback(self) -> None:
        old = "in-8443-tcp"
        new = "in-8443-xhttp"
        template = {
            "routing": {"rules": [{"inboundTag": [old, new], "balancerTag": "proxy"}]},
            "outbounds": [{"protocol": "loopback", "settings": {"inboundTag": old}}],
        }
        revised = retag_template(template, {old: new})
        self.assertEqual(revised["routing"]["rules"][0]["inboundTag"], [new])
        self.assertEqual(revised["outbounds"][0]["settings"]["inboundTag"], new)
        self.assertEqual(template["outbounds"][0]["settings"]["inboundTag"], old)
