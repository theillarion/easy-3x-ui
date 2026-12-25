"""Check custom inbound templates without creating Docker containers."""

import json
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import create_autospec, patch

from setup3ui import ASSETS
from setup3ui.config import validate_config
from setup3ui.panel import inbounds
from setup3ui.panel.api import PanelAPI


class InboundTemplateTests(TestCase):
    def setUp(self) -> None:
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.api = create_autospec(PanelAPI, instance=True)
        hosts = []

        def call_panel(endpoint, body=None, **_options):
            if endpoint == "panel/api/inbounds/add":
                return {"id": body["port"]}
            if endpoint.startswith("panel/api/hosts/byInbound/"):
                return hosts
            if endpoint == "panel/api/hosts/add":
                hosts.append(body | {"groupId": "fixture"})
            return None

        self.api.call.side_effect = call_panel
        self.config = {"domain": "example.org", "email": "fixture@example.org"}
        self.private_key = "a" * 43
        self.public_key = "b" * 43
        keys = patch.object(
            inbounds,
            "docker",
            return_value=CompletedProcess(
                [],
                0,
                f"Private key: {self.private_key}\nPublic key: {self.public_key}\n",
            ),
        )
        self.keys = keys.start()
        self.addCleanup(keys.stop)

    def test_reality_templates_send_sniffing_to_panel(self) -> None:
        config = validate_config(
            self.config | {"reality": True, "direct_xhttp": True}
        )
        with redirect_stdout(StringIO()):
            inbounds.create_inbounds(self.api, config, "fixture")

        for call, network in zip(
            self.api.call.call_args_list[:2], ("tcp", "xhttp"), strict=True
        ):
            endpoint, inbound = call.args
            with self.subTest(network=network):
                self.assertEqual(endpoint, "panel/api/inbounds/add")
                self.assertEqual(inbound["streamSettings"]["network"], network)
                settings = inbound["streamSettings"]["realitySettings"]["settings"]
                self.assertEqual(settings["fingerprint"], "firefox")
                self.assertEqual(
                    inbound["sniffing"],
                    {
                        "enabled": True,
                        "destOverride": ["http", "tls", "quic"],
                        "routeOnly": True,
                    },
                )

    def test_direct_xhttp_uses_custom_fields_and_runtime_values(self) -> None:
        copy = self.directory / "custom.json"
        data = json.loads((ASSETS / "templates" / "direct-xhttp.json").read_text())
        data.update(port=9999, remark="Personal XHTTP")
        data["settings"]["clients"] = [{"id": "ignored"}]
        data["streamSettings"]["xhttpSettings"].update(
            mode="stream-one", path="/ignored"
        )
        data["streamSettings"]["realitySettings"]["privateKey"] = "ignored"
        copy.write_text(json.dumps(data), encoding="utf-8")
        config = validate_config(
            self.config
            | {
                "direct_xhttp": True,
                "direct_xhttp_path": "/media/x",
                "reality_sni": ["tls.example.org"],
                "inbound_templates": {"direct_xhttp": str(copy)},
            }
        )
        with redirect_stdout(StringIO()):
            inbounds.create_inbounds(self.api, config, "fixture")
        _, created = self.api.call.call_args_list[0].args
        self.assertEqual(created["remark"], "Personal XHTTP")
        self.assertEqual(created["port"], 8443)
        self.assertEqual(created["tag"], "in-8443-xhttp")
        self.assertEqual(created["settings"]["clients"], [])
        stream = created["streamSettings"]
        self.assertEqual(
            stream["xhttpSettings"], {"mode": "stream-one", "path": "/media/x"}
        )
        self.assertEqual(stream["realitySettings"]["privateKey"], self.private_key)
        self.assertEqual(stream["realitySettings"]["serverNames"], ["tls.example.org"])
        self.assertEqual(
            stream["realitySettings"]["settings"]["publicKey"], self.public_key
        )
        self.assertEqual(len(stream["realitySettings"]["shortIds"]), 8)
        self.api.call.assert_called_with("panel/api/server/restartXrayService", {})

    def test_cdn_preserves_template_defaults_and_applies_yaml(self) -> None:
        copy = self.directory / "custom-yandex.json"
        data = json.loads((ASSETS / "templates" / "yandex.json").read_text())
        data["tag"] = "tag-from-template"
        data["streamSettings"]["xhttpSettings"]["serverMaxHeaderBytes"] = 32768
        copy.write_text(json.dumps(data), encoding="utf-8")
        config = validate_config(
            self.config
            | {
                "https": "caddy",
                "cdn": [
                    {
                        "provider": "yandex",
                        "edge": "edge.example.org",
                        "path": "/media/test",
                        "remark": "Home",
                    }
                ],
                "inbound_templates": {"yandex": str(copy)},
            }
        )
        with redirect_stdout(StringIO()):
            inbounds.create_inbounds(self.api, config, "fixture")
        _, created = self.api.call.call_args_list[0].args
        self.assertEqual(created["listen"], "127.0.0.1")
        self.assertEqual(created["remark"], "Home")
        self.assertEqual(created["tag"], "tag-from-template")
        self.assertEqual(created["settings"]["clients"], [])
        stream = created["streamSettings"]
        self.assertEqual(stream["xhttpSettings"]["path"], "/media/test")
        self.assertEqual(stream["xhttpSettings"]["serverMaxHeaderBytes"], 32768)
        self.assertEqual(stream["externalProxy"][0]["dest"], "edge.example.org")
        self.assertEqual(stream["externalProxy"][0]["remark"], "example")
        self.keys.assert_not_called()

        data["tag"] = ""
        data["streamSettings"]["externalProxy"][0]["port"] = 9443
        copy.write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(
            inbounds._cdn(config["cdn"][0], config)["tag"], "in-8080-xhttp-cdn-yandex"
        )

    def test_explicit_cdn_tag_is_used_for_creation_only(self) -> None:
        from setup3ui.deploy.reconfigure import _sync_cdn

        backend = {
            "provider": "yandex",
            "edge": "edge.example.org",
            "path": "/media/test",
            "port": 8081,
        }
        self.assertEqual(inbounds._cdn(backend, {})["tag"], "in-8081-xhttp-cdn-yandex")
        inbound = inbounds._cdn(backend | {"tag": "explicit-tag"}, {})
        self.assertEqual(inbound["tag"], "explicit-tag")
        _sync_cdn(inbound, backend | {"tag": "other-tag", "path": "/media/new"})
        self.assertEqual(inbound["tag"], "explicit-tag")
        self.assertEqual(
            inbound["streamSettings"]["xhttpSettings"]["path"], "/media/new"
        )
        _sync_cdn(inbound, backend | {"path": "/media/new2"}, {"domain": "ru2.example.org"})
        self.assertEqual(inbound["streamSettings"]["externalProxy"][0]["remark"], "ru2")

    def test_cdn_host_remark_prefers_node_domain_and_falls_back_to_edge(self) -> None:
        backend = {"provider": "yandex", "edge": "edge-yandex.ru1.example.org", "path": "/media/hls/a/index.m3u8", "port": 8080}
        self.assertEqual(inbounds.cdn_host_remark(backend, {"domain": "ru1.example.org"}), "ru1")
        self.assertEqual(inbounds.cdn_host_remark(backend, {"reality_address": "ru2.example.org"}), "ru2")
        self.assertEqual(inbounds.cdn_host_remark(backend, {}), "edge-yandex")

    def test_exit_role_sets_route_only_false_while_transit_keeps_true(self) -> None:
        exit_cfg = validate_config(self.config | {"role": "exit"})
        transit_cfg = validate_config(
            self.config | {"role": "transit", "transit": {"allow_pending_exits": True}}
        )
        with redirect_stdout(StringIO()):
            inbounds.create_inbounds(self.api, exit_cfg, "fixture")
        exit_calls = [call.args[1] for call in self.api.call.call_args_list if call.args[0] == "panel/api/inbounds/add"]
        self.assertEqual(len(exit_calls), 2)
        for item in exit_calls:
            self.assertEqual(item["sniffing"], {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": False})

        self.api.call.reset_mock()
        with redirect_stdout(StringIO()):
            inbounds.create_inbounds(self.api, transit_cfg, "fixture")
        transit_calls = [call.args[1] for call in self.api.call.call_args_list if call.args[0] == "panel/api/inbounds/add"]
        self.assertEqual(len(transit_calls), 2)
        for item in transit_calls:
            self.assertTrue(item["sniffing"]["routeOnly"])

    def test_managed_inbounds_get_stable_subscription_sort_indices(self) -> None:
        out_a = self.directory / "transit-en1.json"
        out_a.write_text(
            json.dumps({
                "tag": "transit-en1",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "en1.example.org", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111"}]}]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "en1.example.org"}},
            }),
            encoding="utf-8",
        )
        warp_out = self.directory / "warp-en1.json"
        warp_out.write_text(
            json.dumps({
                "tag": "warp-en1",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "en1.example.org", "port": 443, "users": [{"id": "22222222-2222-2222-2222-222222222222"}]}]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "en1.example.org"}},
            }),
            encoding="utf-8",
        )
        config = validate_config({
            "role": "transit",
            "domain": "ru1.example.org",
            "email": "test@example.org",
            "https": "caddy",
            "reality": True,
            "direct_xhttp": True,
            "cdn": [{"provider": "yandex", "edge": "edge.example.org"}],
            "transit": {"outbound_files": [str(out_a)], "warp_outbound_files": [str(warp_out)]},
            "pinned_exits_enabled": True,
            "pinned_exits_failback_enabled": True,
            "pinned_exits": [{"exit": "transit-en1", "enabled": False}],
        })
        hosts_by_inbound: dict[int, list[dict[str, object]]] = {}

        def call_panel(endpoint, body=None, **_options):
            if endpoint == "panel/api/inbounds/add":
                return {"id": body["port"]}
            if endpoint.startswith("panel/api/hosts/byInbound/"):
                return hosts_by_inbound.setdefault(int(endpoint.rsplit("/", 1)[-1]), [])
            if endpoint == "panel/api/hosts/add":
                inbound_id = body["inboundIds"][0]
                hosts_by_inbound.setdefault(inbound_id, []).append(body | {"groupId": f"group-{inbound_id}"})
            return None

        self.api.call.side_effect = call_panel
        with redirect_stdout(StringIO()):
            inbounds.create_inbounds(self.api, config, "fixture")
        added = {
            call.args[1]["tag"]: call.args[1]
            for call in self.api.call.call_args_list
            if call.args[0] == "panel/api/inbounds/add"
        }
        tags = inbounds.configured_inbound_tags(config)
        self.assertEqual(
            {tag: added[tag]["subSortIndex"] for tag in tags},
            dict(zip(tags, (100_100_000, 300_100_000, 400_100_000, 500_100_001, 600_100_001, 200_100_001), strict=True)),
        )

    def test_subscription_sort_index_keeps_administrator_order(self) -> None:
        order = inbounds.SubscriptionOrder({"domain": "ru2.example.org"})
        for kind, index in (
            ("primary", 10), ("cdn", 20), ("failback", 30),
            ("warp", 40), ("pinned", 50), ("pinned_failback", 60),
        ):
            for value in (None, 0, 1, index):
                inbound: dict[str, object] = {}
                if value is not None:
                    inbound["subSortIndex"] = value
                with self.subTest(kind=kind, value=value):
                    order.apply(inbound, kind)
                    self.assertEqual(inbound["subSortIndex"], order.index(kind))
        for value in (7, 10, 30):
            custom = {"subSortIndex": value}
            order.apply(custom, "cdn", 8080, previous=order)
            self.assertEqual(custom["subSortIndex"], value)

    def test_subscription_order_across_nodes_and_reordered_exits(self) -> None:
        rows = []
        for role, labels in (("exit", ("en10", "en2")), ("transit", ("ru2", "ru1"))):
            for label in labels:
                config = {"role": role, "domain": f"{label}.example.org"}
                exits = ("en10", "en2")
                order = inbounds.SubscriptionOrder(config, exits)
                for kind in ("failback", "primary"):
                    rows.append((order.index(kind), f"{label}-{kind}"))
                if role == "transit":
                    for kind in ("pinned_failback", "pinned"):
                        for slug in exits:
                            rows.append((order.index(kind, slug), f"{label}-{kind}-{slug}"))
                    rows.extend((order.index(k), f"{label}-{k}") for k in ("warp", "cdn"))
        self.assertEqual(len(set(index for index, _ in rows)), len(rows))
        self.assertEqual([name for _, name in sorted(rows)], [
            "ru1-primary", "ru2-primary", "ru1-cdn", "ru2-cdn",
            "ru1-failback", "ru2-failback", "ru1-warp", "ru2-warp",
            "ru1-pinned-en2", "ru1-pinned-en10", "ru2-pinned-en2", "ru2-pinned-en10",
            "ru1-pinned_failback-en2", "ru1-pinned_failback-en10",
            "ru2-pinned_failback-en2", "ru2-pinned_failback-en10",
            "en2-primary", "en10-primary", "en2-failback", "en10-failback",
        ])

    def test_cdn_insert_moves_only_generated_ranks(self) -> None:
        first = {"provider": "yandex", "port": 8080, "edge": "a.example.org"}
        new = {"provider": "selectel", "port": 8082, "edge": "b.example.org"}
        old = inbounds.SubscriptionOrder({"cdn": [first]})
        order = inbounds.SubscriptionOrder({"cdn": [first, new]})
        row = {"subSortIndex": old.index("cdn", 8080)}
        order.apply(row, "cdn", 8080, previous=old)
        self.assertLess(order.index("cdn", 8082), row["subSortIndex"])
        self.assertEqual(row["subSortIndex"], order.index("cdn", 8080))

    def test_multiple_backends_from_one_provider_get_distinct_listener_port_tags(
        self,
    ) -> None:
        config = validate_config(
            self.config
            | {
                "https": "caddy",
                "cdn": [
                    {
                        "provider": "yandex",
                        "edge": "edge.example.org",
                        "path": "/media/first",
                    },
                    {
                        "provider": "yandex",
                        "edge": "edge.example.org",
                        "path": "/media/second",
                    },
                ],
            }
        )
        first, second = (
            inbounds._cdn(backend, config)["tag"] for backend in config["cdn"]
        )
        self.assertEqual(first, "in-8080-xhttp-cdn-yandex")
        self.assertEqual(second, "in-8081-xhttp-cdn-yandex")
        self.assertNotEqual(first, second)

    def test_bad_template_fails_before_key_generation_and_api_calls(self) -> None:
        copy = self.directory / "invalid.json"
        config = validate_config(
            self.config | {"reality": True, "inbound_templates": {"reality": str(copy)}}
        )
        missing_settings = {
            "protocol": "vless",
            "streamSettings": {"network": "tcp", "security": "reality"},
        }
        for payload, error in (
            ("invalid json", "Could not read inbound template reality"),
            ("[]", "must contain a JSON object"),
            ("{}", "must use VLESS"),
            (json.dumps(missing_settings), "missing a settings object"),
        ):
            copy.write_text(payload, encoding="utf-8")
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                inbounds.create_inbounds(self.api, config, "fixture")
        self.keys.assert_not_called()
        self.api.call.assert_not_called()

    def test_template_mapping_rejects_unknown_names_and_relative_paths(self) -> None:
        for templates, error in (
            ([], "must be a mapping"),
            ({"unknown": "/tmp/custom.json"}, "Unknown inbound_templates fields"),
            ({"reality": "custom.json"}, "must be an absolute path"),
        ):
            with (
                self.subTest(templates=templates),
                self.assertRaisesRegex(ValueError, error),
            ):
                validate_config(self.config | {"inbound_templates": templates})

    def test_builtin_xhttp_templates_omit_default_placement_keys(self) -> None:
        for name in ("direct-xhttp.json", "selectel.json", "yandex.json"):
            data = json.loads((ASSETS / "templates" / name).read_text(encoding="utf-8"))
            xhttp = data["streamSettings"]["xhttpSettings"]
            with self.subTest(template=name):
                for key in ("sessionIDPlacement", "sessionPlacement", "seqPlacement"):
                    self.assertNotIn(key, xhttp)

        timeweb = json.loads((ASSETS / "templates" / "timeweb.json").read_text(encoding="utf-8"))
        self.assertEqual(timeweb["remark"], "CDN (Timeweb)")
        tw_xhttp = timeweb["streamSettings"]["xhttpSettings"]
        self.assertEqual(tw_xhttp["uplinkHTTPMethod"], "GET")
        self.assertEqual(tw_xhttp["uplinkDataPlacement"], "body")
        self.assertEqual(tw_xhttp["sessionIDPlacement"], "query")
        self.assertEqual(tw_xhttp["seqPlacement"], "query")
        self.assertEqual(tw_xhttp["scMaxEachPostBytes"], "400000-800000")
        self.assertEqual(tw_xhttp["xPaddingHeader"], "X-Request-ID")

        yandex = json.loads((ASSETS / "templates" / "yandex.json").read_text(encoding="utf-8"))
        yx_xhttp = yandex["streamSettings"]["xhttpSettings"]
        self.assertEqual(yx_xhttp["scMaxEachPostBytes"], "20480")
        self.assertEqual(yx_xhttp["scMinPostsIntervalMs"], "40-60")
        self.assertEqual(yx_xhttp["scMaxBufferedPosts"], 64)
        self.assertEqual(yx_xhttp["uplinkChunkSize"], 16384)
        self.assertEqual(yx_xhttp["serverMaxHeaderBytes"], 65536)
        self.assertEqual(yx_xhttp["xmux"]["maxConcurrency"], "4-8")
        self.assertEqual(yx_xhttp["xmux"]["hMaxRequestTimes"], "200-400")

    def test_beget_profile_preserves_transport_settings(self) -> None:
        backend = {"provider": "beget", "edge": "b.example.org", "port": 8084, "path": "/media/custom.ts"}
        inbound = inbounds._cdn(backend, {})
        self.assertEqual(inbound["remark"], "CDN (Beget)")
        self.assertEqual(inbound["tag"], "in-8084-xhttp-cdn-beget")
        stream = inbound["streamSettings"]
        proxy, = stream["externalProxy"]
        self.assertEqual((proxy["dest"], proxy["port"], proxy["forceTls"]), (backend["edge"], 443, "tls"))
        xhttp = stream["xhttpSettings"]
        self.assertEqual(xhttp["path"], backend["path"])
        self.assertEqual(xhttp["mode"], "packet-up")
        self.assertEqual((xhttp["uplinkHTTPMethod"], xhttp["uplinkDataPlacement"]), ("GET", "body"))
        self.assertEqual((xhttp["sessionIDPlacement"], xhttp["sessionIDKey"]), ("query", "sid"))
        self.assertEqual((xhttp["seqPlacement"], xhttp["seqKey"]), ("query", "offset"))
        self.assertEqual((xhttp["xPaddingKey"], xhttp["xPaddingBytes"]), ("_token", "4-10"))
        self.assertEqual(xhttp["scMaxEachPostBytes"], "131072-262144")
        self.assertEqual(xhttp["xmux"]["maxConcurrency"], "0")
        self.assertEqual(xhttp["xmux"]["maxConnections"], "4-8")

    def test_vk_profile_preserves_transport_settings(self) -> None:
        backend = {"provider": "vk", "edge": "vk-edge.example.org", "port": 8083, "path": "/media/hls/a/index.m3u8"}
        inbound = inbounds._cdn(backend, {})
        stream = inbound["streamSettings"]
        self.assertEqual(stream["xhttpSettings"], {
            "path": backend["path"],
            "mode": "packet-up",
            "uplinkHTTPMethod": "GET",
            "uplinkDataPlacement": "body",
            "sessionIDPlacement": "query",
            "sessionIDKey": "session",
            "seqPlacement": "query",
            "seqKey": "part",
            "scMaxEachPostBytes": "100000-300000",
            "scMaxBufferedPosts": 64,
            "scMinPostsIntervalMs": "20-45",
            "xPaddingBytes": "550-1450",
            "xPaddingObfsMode": True,
            "xPaddingKey": "_t",
            "xPaddingPlacement": "query",
            "xPaddingMethod": "tokenish",
        })
        proxy, = stream["externalProxy"]
        self.assertEqual((proxy["dest"], proxy["port"], proxy["forceTls"]), (backend["edge"], 443, "tls"))

    def test_cdn_default_remarks_for_transit_non_transit_and_overrides(self) -> None:
        self.assertEqual(inbounds.default_cdn_remark("selectel"), "CDN (Selectel)")
        self.assertEqual(inbounds.default_cdn_remark("yandex"), "CDN (Yandex)")
        self.assertEqual(inbounds.default_cdn_remark("timeweb"), "CDN (Timeweb)")
        self.assertEqual(inbounds.default_cdn_remark("selectel", role="transit"), "🇪🇺 AUTO 📱 MOBILE (Selectel)")
        self.assertEqual(inbounds.default_cdn_remark("yandex", role="transit"), "🇪🇺 AUTO 📱 MOBILE (Yandex)")
        self.assertEqual(inbounds.default_cdn_remark("timeweb", role="transit"), "🇪🇺 AUTO 📱 MOBILE (Timeweb)")

        for provider, expected in (
            ("beget", "🇪🇺 AUTO 📱 MOBILE (Beget)"),
            ("vk", "🇪🇺 AUTO 📱 MOBILE (VK)"),
            ("selectel", "🇪🇺 AUTO 📱 MOBILE (Selectel)"),
            ("yandex", "🇪🇺 AUTO 📱 MOBILE (Yandex)"),
            ("timeweb", "🇪🇺 AUTO 📱 MOBILE (Timeweb)"),
        ):
            backend = {"provider": provider, "edge": "edge.example.org", "origin": "node.example.org", "port": 8080, "path": "/media/hls/a/index.m3u8"}
            self.assertEqual(inbounds._cdn(backend, {"role": "transit"})["remark"], expected)
            self.assertEqual(inbounds._cdn(backend, {"role": "exit"})["remark"], expected.replace("🇪🇺 AUTO 📱 MOBILE", "CDN"))
            self.assertEqual(inbounds._cdn(backend | {"remark": "Custom"}, {"role": "transit"})["remark"], "Custom")

        custom_tpl = self.directory / "custom-timeweb.json"
        tpl = json.loads((ASSETS / "templates" / "timeweb.json").read_text(encoding="utf-8"))
        tpl["remark"] = "My Timeweb Template"
        custom_tpl.write_text(json.dumps(tpl), encoding="utf-8")
        inbound = inbounds._cdn(
            {"provider": "timeweb", "edge": "edge.example.org", "port": 8080, "path": "/media/hls/a/index.m3u8"},
            {"role": "transit", "inbound_templates": {"timeweb": str(custom_tpl)}},
        )
        self.assertEqual(inbound["remark"], "My Timeweb Template")

    def test_configured_and_disabled_inbound_tags_and_verify_transit_errors(self) -> None:
        out_a = self.directory / "transit-en1.json"
        out_a.write_text(
            json.dumps({
                "tag": "transit-en1",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "en1.example.org", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111"}]}]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "en1.example.org"}},
            }),
            encoding="utf-8",
        )
        warp_out = self.directory / "warp-en1.json"
        warp_out.write_text(
            json.dumps({
                "tag": "warp-en1",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "en1.example.org", "port": 443, "users": [{"id": "22222222-2222-2222-2222-222222222222"}]}]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "en1.example.org"}},
            }),
            encoding="utf-8",
        )
        cfg = validate_config({
            "role": "transit",
            "domain": "ru1.example.org",
            "email": "test@example.org",
            "https": "caddy",
            "reality": True,
            "direct_xhttp": True,
            "direct_xhttp_enabled": False,
            "cdn": [{"provider": "yandex", "edge": "edge.example.org"}],
            "transit": {"outbound_files": [str(out_a)], "warp_outbound_files": [str(warp_out)]},
            "pinned_exits_enabled": True,
            "pinned_exits_failback_enabled": False,
            "pinned_exits": [{"exit": "transit-en1", "enabled": False}],
        })
        tags = inbounds.configured_inbound_tags(cfg, verify_sniffing=True)
        self.assertIn("in-8445-tcp-warp", tags)
        self.assertIn("in-8450-tcp-en1", tags)
        self.assertIn("in-8451-xhttp-en1", tags)
        self.assertIn("in-8080-xhttp-cdn-yandex", tags)

        disabled = inbounds.disabled_configured_inbound_tags(cfg)
        self.assertEqual(disabled, {"in-8446-xhttp", "in-8450-tcp-en1", "in-8451-xhttp-en1"})

        for bad_inbounds, error in (
            ("not-a-list", "did not return its inbounds"),
            (["not-a-dict"], "invalid inbound"),
            ([{"enable": True, "protocol": "vless", "sniffing": {"enabled": True, "routeOnly": False}}], "without a tag"),
            ([{"enable": True, "tag": "api", "protocol": "vless", "sniffing": {"enabled": True, "routeOnly": False}}], "reserved or duplicate"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                inbounds.verify_transit_inbounds(bad_inbounds, [])

    def test_prepare_host_write_host_and_create_inbounds_branches(self) -> None:
        from setup3ui.panel.api import PanelResponseUnavailable

        self.api.call.side_effect = None
        self.api.call.return_value = "not-a-list"
        with self.assertRaisesRegex(ValueError, "did not return Hosts"):
            inbounds.prepare_host(self.api, 1, "new.example.org", 443, xhttp=False)

        self.api.call.return_value = [{"groupId": "g-1", "inboundIds": [1], "hosts": ["old.example.org"], "port": 443}]
        endpoint, body = inbounds.prepare_host(
            self.api, 1, "new.example.org", 443, xhttp=False, previous_address="old.example.org",
        )
        self.assertEqual(endpoint, "panel/api/hosts/update/g-1")
        self.assertEqual(body["hosts"], ["new.example.org"])

        self.api.call.return_value = [{"groupId": "g-1", "inboundIds": [1, 2], "hosts": ["new.example.org"], "port": 443}]
        with self.assertRaisesRegex(ValueError, "Conflicting or shared Host"):
            inbounds.prepare_host(self.api, 1, "new.example.org", 443, xhttp=False)

        self.api.call.return_value = [{"groupId": "bad id!", "inboundIds": [1], "hosts": ["new.example.org"], "port": 443}]
        with self.assertRaisesRegex(ValueError, "invalid Host group"):
            inbounds.prepare_host(self.api, 1, "new.example.org", 443, xhttp=False)

        # write_host tolerates PanelResponseUnavailable when subsequent read matches
        self.api.call.side_effect = [
            PanelResponseUnavailable("timeout"),
            [{"groupId": "g-1", "inboundIds": [1], "hosts": ["new.example.org"], "port": 443, "remark": inbounds.host_remark("new.example.org"), "isDisabled": False}],
        ]
        inbounds.write_host(self.api, ("panel/api/hosts/add", {"inboundIds": [1], "hosts": ["new.example.org"], "port": 443}))

        # write_host raises when panel did not retain the Host
        self.api.call.side_effect = [None, []]
        with self.assertRaisesRegex(ValueError, "did not retain the Host"):
            inbounds.write_host(self.api, ("panel/api/hosts/add", {"inboundIds": [1], "hosts": ["new.example.org"], "port": 443}))

        # add_inbound requires integer id for xhttp+reality
        self.api.call.side_effect = None
        self.api.call.return_value = {}
        with self.assertRaisesRegex(ValueError, "did not return an ID"):
            inbounds.add_inbound(
                self.api,
                {"remark": "XHTTP", "port": 8443, "streamSettings": {"network": "xhttp", "security": "reality"}},
                {"direct_xhttp_address": "x.example.org", "direct_xhttp_port": 8443},
            )

        # create_inbounds rejects reserved/duplicate tags and skips restart when empty (panel role)
        with self.assertRaisesRegex(ValueError, "cannot use the reserved API tag"):
            inbounds.create_inbounds(
                self.api,
                validate_config(self.config | {"reality": True, "reality_tag": "api"}),
                "fixture",
            )

        self.api.call.reset_mock()
        panel_cfg = validate_config({"role": "panel", "domain": "p.example.org", "email": "test@example.org"})
        inbounds.create_inbounds(self.api, panel_cfg, "fixture")
        self.api.call.assert_not_called()
