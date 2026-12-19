"""Tests for F-008: automatic subscription_hosts via node-sync API and node sync CLI."""

import json
from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import MagicMock, patch

import yaml

from setup3ui import cli
from setup3ui.deploy import lifecycle
from setup3ui.panel import managed_inbounds


class PanelAutoHostsTests(TestCase):
    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def _tok(self, name: str = "ru1.token") -> Path:
        p = self.root / name
        p.write_text("node-sync-token-123\n", encoding="utf-8")
        p.chmod(0o600)
        return p

    def test_discover_node_host_endpoints_skips_manual_inbounds(self) -> None:
        tok = self._tok()
        node_opt = {
            "name": "RU1",
            "url": "https://master.ru1.example.org:443/p/",
            "token_file": str(tok),
            "inbounds": ["all"],
            "allow_private_address": False,
        }
        remote = [
            {
                "id": 1, "port": 8444, "tag": "in-8444-tcp", "protocol": "vless",
                "streamSettings": json.dumps({
                    "network": "tcp", "security": "reality",
                    "externalProxy": [{"dest": "ru1.example.org", "port": 443}],
                }),
            },
            {
                "id": 2, "port": 8446, "tag": "in-8443-xhttp", "protocol": "vless",
                "streamSettings": json.dumps({"network": "xhttp", "security": "reality"}),
            },
            {
                "id": 3, "port": 8445, "tag": "in-8445-tcp-warp", "protocol": "vless",
                "streamSettings": json.dumps({"network": "tcp", "security": "reality"}),
            },
            {
                "id": 4, "port": 8454, "tag": "in-8454-tcp-en3", "protocol": "vless",
                "streamSettings": json.dumps({"network": "tcp", "security": "reality"}),
            },
            {
                "id": 5, "port": 8455, "tag": "in-8455-xhttp-en3", "protocol": "vless",
                "streamSettings": json.dumps({"network": "xhttp", "security": "reality"}),
            },
            {
                "id": 9, "port": 9000, "tag": "in-9000-manual-custom", "protocol": "vless",
                "streamSettings": json.dumps({"network": "tcp", "security": "reality"}),
            },
        ]
        endpoints = managed_inbounds.discover_node_host_endpoints(node_opt, remote_inbounds=remote)
        self.assertEqual(
            endpoints,
            [
                ("tcp", 8444, "ru1.example.org", 443, None),
                ("xhttp", 8446, "ru1.example.org", 8443, None),
                ("tcp", 8445, "ru1.example.org", 443, None),
                ("tcp", 8454, "ru1.example.org", 443, "ru1→en3"),
                ("xhttp", 8455, "ru1.example.org", 8443, "ru1→en3"),
            ],
        )

    def test_panel_host_changes_auto_discovers_and_merges_explicit_overrides(self) -> None:
        tok = self._tok()
        node_opt = {
            "name": "RU1",
            "url": "https://master.ru1.example.org:443/p/",
            "token_file": str(tok),
            "inbounds": ["all"],
            "allow_private_address": False,
        }
        remote = [
            {"id": 1, "port": 8444, "tag": "in-8444-tcp", "protocol": "vless", "streamSettings": '{"network":"tcp","security":"reality","externalProxy":[{"dest":"ru1.example.org","port":443}]}'},
            {"id": 2, "port": 8454, "tag": "in-8454-tcp-en3", "protocol": "vless", "streamSettings": '{"network":"tcp","security":"reality"}'},
        ]
        api = MagicMock()
        api.call.side_effect = lambda endpoint, *_a, **_kw: (
            [{"id": 3, "name": "RU1", "transitive": False}]
            if endpoint == "panel/api/nodes/list"
            else [
                {"id": 10, "nodeId": 3, "port": 8444, "protocol": "vless", "tag": "n3-in-8444-tcp", "streamSettings": '{"network":"tcp","security":"reality"}'},
                {"id": 11, "nodeId": 3, "port": 8454, "protocol": "vless", "tag": "n3-in-8454-tcp", "streamSettings": '{"network":"tcp","security":"reality"}'},
            ]
            if endpoint == "panel/api/inbounds/list"
            else []
        )
        cfg_auto = {"role": "panel", "panel_nodes": [node_opt]}
        with patch("setup3ui.panel.nodes._remote_call", return_value=remote):
            changes = managed_inbounds.panel_host_changes(api, cfg_auto)
        self.assertEqual(len(changes), 2)
        self.assertEqual(changes[1][1]["inboundIds"], [11])
        self.assertEqual(changes[1][1]["remark"], "ru1→en3")

        # Explicit subscription_hosts override keeps custom tcp_port=1443 and address, while auto-adding port 8454
        cfg_hybrid = cfg_auto | {
            "subscription_hosts": [{
                "node": "RU1",
                "address": "custom.example.org",
                "tcp_port": 1443,
                "tcp_inbound_port": 8444,
                "xhttp_port": 8443,
                "xhttp_inbound_port": 8444,
            }],
        }
        # Give xhttp inbound too for explicit xhttp_inbound_port or keep tcp only by matching existing 8444
        cfg_hybrid["subscription_hosts"][0]["xhttp_inbound_port"] = 8446
        api.call.side_effect = lambda endpoint, *_a, **_kw: (
            [{"id": 3, "name": "RU1", "transitive": False}]
            if endpoint == "panel/api/nodes/list"
            else [
                {"id": 10, "nodeId": 3, "port": 8444, "protocol": "vless", "tag": "n3-in-8444-tcp", "streamSettings": '{"network":"tcp","security":"reality"}'},
                {"id": 12, "nodeId": 3, "port": 8446, "protocol": "vless", "tag": "n3-in-8446-xhttp", "streamSettings": '{"network":"xhttp","security":"reality"}'},
                {"id": 11, "nodeId": 3, "port": 8454, "protocol": "vless", "tag": "n3-in-8454-tcp", "streamSettings": '{"network":"tcp","security":"reality"}'},
            ]
            if endpoint == "panel/api/inbounds/list"
            else []
        )
        with patch("setup3ui.panel.nodes._remote_call", return_value=remote):
            hybrid_changes = managed_inbounds.panel_host_changes(api, cfg_hybrid)
        ports_by_id = {body["inboundIds"][0]: (body["hosts"][0], body["port"], body["remark"]) for _, body in hybrid_changes}
        self.assertEqual(ports_by_id[10], ("custom.example.org", 1443, "custom"))
        self.assertEqual(ports_by_id[11], ("custom.example.org", 1443, "custom→en3"))

    def test_add_panel_node_and_sync_panel_nodes_and_cli(self) -> None:
        tok = self._tok()
        node_opt = {
            "name": "RU1",
            "url": "https://master.ru1.example.org:443/p/",
            "token_file": str(tok),
            "inbounds": ["all"],
            "allow_private_address": False,
        }
        (self.root / "config.yml").write_text("role: panel\n", encoding="utf-8")
        cfg = {"role": "panel", "panel_nodes": []}
        api = MagicMock()
        with (
            patch("setup3ui.panel.nodes.prepare_nodes", return_value=["upd"]) as prep,
            patch("setup3ui.panel.nodes.apply_nodes") as apply_fn,
            patch("setup3ui.panel.managed_inbounds.panel_host_changes", return_value=[("panel/api/hosts/add", {"inboundIds": [10]})]),
            patch("setup3ui.panel.inbounds.write_host") as write_host,
            patch.object(lifecycle, "backup_installation", return_value=self.root / "backup"),
        ):
            lifecycle.add_panel_node(self.root, cfg, api, node_opt)
        prep.assert_called_once_with(api, [node_opt])
        apply_fn.assert_called_once()
        write_host.assert_called_once()
        saved = yaml.safe_load((self.root / "config.yml").read_text(encoding="utf-8"))
        self.assertEqual(saved["panel_nodes"][0]["name"], "RU1")

        cfg_with_node = {"role": "panel", "panel_nodes": [node_opt]}
        with (
            patch("setup3ui.panel.nodes.prepare_nodes", return_value=["upd"]) as prep2,
            patch("setup3ui.panel.nodes.apply_nodes") as apply2,
            patch("setup3ui.panel.managed_inbounds.panel_host_changes", return_value=[]),
            patch.object(lifecycle, "backup_installation", return_value=self.root / "backup"),
        ):
            lifecycle.sync_panel_nodes(self.root, cfg_with_node, api, name="RU1")
        prep2.assert_called_once_with(api, [node_opt])
        apply2.assert_called_once()
        with self.assertRaisesRegex(ValueError, "not listed in panel_nodes"):
            lifecycle.sync_panel_nodes(self.root, cfg_with_node, api, name="UNKNOWN")

        with (
            patch("setup3ui.deploy.managed.operation_lock", nullcontext),
            patch("setup3ui.deploy.managed.managed_directory", return_value=self.root),
            patch.object(cli, "read_config", return_value=cfg_with_node),
            patch("setup3ui.deploy.reconfigure._login", return_value=api),
            patch("setup3ui.deploy.lifecycle.sync_panel_nodes") as sync_cli,
        ):
            cli.main(["node", "sync", "--name", "RU1", "--install-dir", str(self.root), "--non-interactive"])
            sync_cli.assert_called_once_with(self.root, cfg_with_node, api, name="RU1")

    def test_discover_edge_cases_and_sync_all_nodes(self) -> None:
        self.assertEqual(managed_inbounds._decode_stream("{bad"), {})
        self.assertEqual(managed_inbounds._decode_stream(123), {})
        self.assertEqual(
            managed_inbounds._public_address_from_inbounds([], "https://master.en1.example.org:443/p/"),
            "en1.example.org",
        )
        tok = self._tok("en1.token")
        node_opt = {
            "name": "EN1",
            "url": "https://master.en1.example.org:443/p/",
            "token_file": str(tok),
            "inbounds": ["all"],
            "allow_private_address": False,
        }
        with patch("setup3ui.panel.nodes._remote_call", return_value="bad"), self.assertRaisesRegex(ValueError, "inbounds"):
            managed_inbounds.discover_node_host_endpoints(node_opt)

        # Unknown protocol, non-reality, invalid port, and non-matching xhttp tag are skipped
        endpoints = managed_inbounds.discover_node_host_endpoints(
            node_opt,
            remote_inbounds=[
                {"id": 1, "port": 8444, "tag": "in-8444-tcp", "protocol": "vmess", "streamSettings": {"network": "tcp", "security": "reality"}},
                {"id": 2, "port": 8443, "tag": "in-8443-xhttp", "protocol": "vless", "streamSettings": {"network": "xhttp", "security": "none"}},
                {"id": 3, "port": "bad", "tag": "in-8444-tcp", "protocol": "vless", "streamSettings": {"network": "tcp", "security": "reality"}},
                {"id": 4, "port": 8080, "tag": "in-8080-xhttp-cdn-yandex", "protocol": "vless", "streamSettings": {"network": "xhttp", "security": "reality"}},
                {"id": 5, "port": 8444, "tag": "in-8444-tcp", "protocol": "vless", "streamSettings": {"network": "ws", "security": "reality"}},
            ],
        )
        self.assertEqual(endpoints, [])

        # sync_panel_nodes with empty panel_nodes and with all nodes
        api = MagicMock()
        lifecycle.sync_panel_nodes(self.root, {"role": "panel", "panel_nodes": []}, api)
        with (
            patch("setup3ui.panel.nodes.prepare_nodes", return_value=["u"]) as prep,
            patch("setup3ui.panel.nodes.apply_nodes") as apply_fn,
            patch("setup3ui.panel.managed_inbounds.panel_host_changes", return_value=[("panel/api/hosts/add", {"inboundIds": [1]})]),
            patch("setup3ui.panel.inbounds.write_host") as wh,
            patch.object(lifecycle, "backup_installation", return_value=self.root / "backup"),
        ):
            lifecycle.sync_panel_nodes(self.root, {"role": "panel", "panel_nodes": [node_opt]}, api)
        prep.assert_called_once_with(api, [node_opt])
        apply_fn.assert_called_once()
        wh.assert_called_once()

    def test_discover_respects_selected_inbounds_and_replace_passes_updated_node(self) -> None:
        tok = self._tok("sel.token")
        node_opt = {
            "name": "RU1",
            "url": "https://master.ru1.example.org:443/p/",
            "token_file": str(tok),
            "inbounds": ["in-8444-tcp"],
            "allow_private_address": False,
        }
        remote = [
            {"id": 1, "port": 8444, "tag": "in-8444-tcp", "protocol": "vless", "streamSettings": {"network": "tcp", "security": "reality"}},
            {"id": 2, "port": 8443, "tag": "in-8443-xhttp", "protocol": "vless", "streamSettings": {"network": "xhttp", "security": "reality"}},
        ]
        endpoints = managed_inbounds.discover_node_host_endpoints(node_opt, remote_inbounds=remote)
        self.assertEqual(endpoints, [("tcp", 8444, "ru1.example.org", 443, None)])

        # panel_host_changes skips discovered inbound missing on central panel
        api = MagicMock()
        api.call.side_effect = lambda ep, *_a, **_kw: (
            [{"id": 3, "name": "RU1", "transitive": False}]
            if ep == "panel/api/nodes/list"
            else [{"id": 10, "nodeId": 3, "port": 8444, "protocol": "vless", "tag": "n3-in-8444-tcp", "streamSettings": '{"network":"tcp","security":"reality"}'}]
            if ep == "panel/api/inbounds/list"
            else []
        )
        with patch("setup3ui.panel.nodes._remote_call", return_value=remote):
            changes = managed_inbounds.panel_host_changes(api, {"role": "panel", "panel_nodes": [node_opt | {"inbounds": ["all"]}]})
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0][1]["inboundIds"], [10])

        # replace_panel_node passes updated panel_nodes entry to apply_node_replace
        old_opt = dict(node_opt, url="https://old.example.org:443/p/")
        new_opt = dict(node_opt, url="https://new.example.org:443/p/")
        (self.root / "config.yml").write_text("role: panel\n", encoding="utf-8")
        rep = MagicMock(name="RU1", in_place=True)
        rep.name = "RU1"
        with (
            patch.object(lifecycle, "prepare_node_replace", return_value=rep),
            patch.object(lifecycle, "apply_node_replace") as apply_rep,
            patch.object(lifecycle, "backup_installation", return_value=self.root / "backup"),
        ):
            lifecycle.replace_panel_node(
                self.root, {"role": "panel", "panel_nodes": [old_opt]}, api, new_opt, interactive=False, confirmed=True,
            )
        passed_cfg = apply_rep.call_args.kwargs["config"]
        self.assertEqual(passed_cfg["panel_nodes"][0]["url"], "https://new.example.org:443/p/")

    def test_discover_node_host_endpoints_uses_direct_port_for_certbot_inbounds(self) -> None:
        node_opt = {"name": "eu-1", "url": "https://master.eu1.example.org:2053/p/"}
        remote = [
            {
                "id": 1,
                "protocol": "vless",
                "port": 33744,
                "listen": "",
                "tag": "in-33744-tcp",
                "streamSettings": json.dumps(
                    {
                        "network": "tcp",
                        "security": "reality",
                        "externalProxy": [{"dest": "eu1.example.org", "port": 33744}],
                    }
                ),
            },
            {
                "id": 2,
                "protocol": "vless",
                "port": 33745,
                "listen": "",
                "tag": "in-33745-xhttp",
                "streamSettings": json.dumps(
                    {
                        "network": "xhttp",
                        "security": "reality",
                        "externalProxy": [{"dest": "eu1.example.org", "port": 33745}],
                    }
                ),
            },
        ]
        endpoints = managed_inbounds.discover_node_host_endpoints(node_opt, remote_inbounds=remote)
        self.assertEqual(
            endpoints,
            [
                ("tcp", 33744, "eu1.example.org", 33744, None),
                ("xhttp", 33745, "eu1.example.org", 33745, None),
            ],
        )

    def test_panel_host_changes_reconciles_adopted_cdn_host_remark(self) -> None:
        api = MagicMock()
        api.call.side_effect = lambda ep, *_a, **_kw: {
            "panel/api/nodes/list": [{"id": 2, "name": "RU1", "transitive": False}],
            "panel/api/inbounds/list": [
                {
                    "id": 10,
                    "nodeId": 2,
                    "port": 8444,
                    "tag": "n2-in-8444-tcp",
                    "protocol": "vless",
                    "streamSettings": json.dumps({"network": "tcp", "security": "reality"}),
                },
                {
                    "id": 12,
                    "nodeId": 2,
                    "port": 8446,
                    "tag": "n2-in-8446-xhttp",
                    "protocol": "vless",
                    "streamSettings": json.dumps({"network": "xhttp", "security": "reality"}),
                },
                {
                    "id": 35,
                    "nodeId": 2,
                    "port": 8080,
                    "tag": "n2-in-8080-xhttp-cdn-yandex",
                    "protocol": "vless",
                    "streamSettings": json.dumps({
                        "network": "xhttp",
                        "security": "none",
                        "externalProxy": [{"dest": "edge-yandex.ru1.example.org", "port": 443, "forceTls": "tls", "remark": "ru1"}],
                    }),
                },
            ],
            "panel/api/hosts/byInbound/10": [
                {"groupId": "g-tcp", "inboundIds": [10], "hosts": ["ru1.example.org"], "port": 443, "remark": "ru1", "isDisabled": False},
            ],
            "panel/api/hosts/byInbound/12": [
                {"groupId": "g-xhttp", "inboundIds": [12], "hosts": ["ru1.example.org"], "port": 8443, "security": "same", "muxParams": '{"enabled":false}', "remark": "ru1", "isDisabled": False},
            ],
            "panel/api/hosts/byInbound/35": [
                {"groupId": "g-cdn", "inboundIds": [35], "hosts": ["edge-yandex.ru1.example.org"], "port": 443, "security": "tls", "remark": "edge-yandex", "isDisabled": False},
            ],
        }[ep]
        cfg = {
            "role": "panel",
            "subscription_hosts": [
                {"node": "RU1", "address": "ru1.example.org", "tcp_port": 443, "xhttp_port": 8443, "tcp_inbound_port": 8444, "xhttp_inbound_port": 8446},
            ],
        }
        changes = managed_inbounds.panel_host_changes(api, cfg, auto_discover=False)
        self.assertEqual(len(changes), 1)
        endpoint, body = changes[0]
        self.assertEqual(endpoint, "panel/api/hosts/update/g-cdn")
        self.assertEqual(body["groupId"], "g-cdn")
        self.assertEqual(body["remark"], "ru1")
        self.assertEqual(body["hosts"], ["edge-yandex.ru1.example.org"])
