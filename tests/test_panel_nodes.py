"""Test direct node configuration, ownership filtering and write confirmation."""

import tempfile
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

from setup3ui.config import validate_config
from setup3ui.panel.api import PanelAPI, PanelResponseUnavailable
from setup3ui.panel.nodes import (
    CLIENTS, INBOUND_DELETE, INBOUNDS, NODES, STATUS, apply_node_remove, apply_node_replace, apply_nodes,
    node_options, prepare_node_remove, prepare_node_replace, prepare_nodes, read_token,
)

NODE = {
    "name": "RU1", "url": "https://ru.example.org/fixture/", "token_file": "/root/ru1.token",
    "inbounds": "all",
}
LOCAL = {"id": 1, "tag": "tcp", "originNodeGuid": "parent"}
REMOTE = [
    LOCAL, {"id": 2, "tag": "xhttp", "nodeId": None},
    {"id": 3, "tag": "child", "nodeId": 2}, {"id": 4, "tag": "grandchild", "originNodeGuid": "child"},
]


class PanelNodeTests(TestCase):
    def setUp(self) -> None:
        self.api = Mock(spec=PanelAPI)
        self.rows = []
        self.central_inbounds = []
        self.timeout = False
        self.api.call.side_effect = self.call
        self.enterContext(patch("setup3ui.panel.nodes.read_token", return_value="secret-example"))
        self.remote = self.enterContext(patch("setup3ui.panel.nodes._remote_call", side_effect=self.remote_call))

    def remote_call(self, url, token, endpoint):
        return {"panelGuid": "parent"} if endpoint == STATUS else REMOTE

    def call(self, endpoint, body=None, **_kwargs):
        if endpoint == STATUS:
            return {"panelGuid": "master"}
        if endpoint == f"{NODES}/list":
            return self.rows
        if endpoint == INBOUNDS:
            return self.central_inbounds
        if endpoint == f"{NODES}/test":
            self.assertNotIn("apiToken", body)
            return {"status": "online"}
        if endpoint in {f"{NODES}/add", f"{NODES}/update/1"}:
            settings = {key: value for key, value in body.items() if key != "apiToken"}
            self.rows = [settings | {"id": 1, "hasApiToken": True, "status": "online", "guid": "parent"}]
            self.central_inbounds = [
                {"nodeId": 1, "originNodeGuid": "parent", "tag": f"n1-{tag}"} for tag in body["inboundTags"]
            ]
            if self.timeout:
                raise PanelResponseUnavailable("timeout")
            return None
        raise AssertionError(endpoint)

    def test_expands_all_excluding_descendants_and_confirms_timeout(self) -> None:
        self.timeout = True
        options = [node_options(NODE, "node")]
        updates = prepare_nodes(self.api, options)
        self.assertNotIn("secret-example", repr(updates))
        apply_nodes(self.api, updates)
        self.assertEqual(self.rows[0]["inboundSyncMode"], "selected")
        self.assertEqual(self.rows[0]["inboundTags"], ["tcp", "xhttp"])
        write = Mock()
        apply_nodes(self.api, prepare_nodes(self.api, options), before_write=write)
        write.assert_not_called()
        update = node_options(NODE | {"inbounds": ["tcp"]}, "node")
        apply_nodes(self.api, prepare_nodes(self.api, [update]), before_write=write)
        write.assert_called_once()
        self.assertEqual(self.rows[0]["inboundTags"], ["tcp"])

    def test_rejects_foreign_missing_and_empty_tags_before_write(self) -> None:
        for tags in (["child"], ["grandchild"], ["tcp", "wrong"]):
            with self.subTest(tags=tags), self.assertRaisesRegex(ValueError, "own inbounds"):
                prepare_nodes(self.api, [node_options(NODE | {"inbounds": tags}, "node")])
        self.assertEqual(self.rows, [])

    def test_rejects_duplicate_direct_guid_and_allows_transitive_view(self) -> None:
        options = [node_options(NODE, "node")]
        self.rows = [{"name": "under-a-node", "guid": "parent", "transitive": True}]
        prepare_nodes(self.api, options)
        self.rows = [{"name": "duplicate-direct", "guid": "parent"}]
        with self.assertRaisesRegex(ValueError, "existing direct registration"):
            prepare_nodes(self.api, options)
        self.rows = []
        with self.assertRaisesRegex(ValueError, "another requested node GUID"):
            prepare_nodes(self.api, [*options, node_options(NODE | {"name": "RU2"}, "node")])

    def test_validate_only_panel_and_reject_invalid_entries(self) -> None:
        raw = {"domain": "example.org", "email": "ops@example.org", "role": "panel", "panel_nodes": [NODE]}
        self.assertEqual(validate_config(raw)["panel_nodes"][0]["inbounds"], ["all"])
        self.assertEqual(validate_config(raw | {"panel_nodes": []})["panel_nodes"], [])
        with self.assertRaisesRegex(ValueError, "requires the panel role"):
            validate_config(raw | {"role": "exit"})
        for node in (
            NODE | {"url": "https://user:pass@ru.example.org/"},
            NODE | {"url": "http://ru.example.org/"},
            NODE | {"url": "https://ru.example.org:65536/"},
            NODE | {"token_file": "relative.token"}, NODE | {"inbounds": ["all", "tcp"]},
        ):
            with self.subTest(node=node), self.assertRaisesRegex(ValueError, "panel_nodes"):
                validate_config(raw | {"panel_nodes": [node]})
        with self.assertRaisesRegex(ValueError, "unique"):
            validate_config(raw | {"panel_nodes": [NODE, NODE]})

    def test_token_permissions_and_format(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            token = Path(temporary) / "token"
            token.write_text("test-token\n")
            token.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "only by its owner"):
                read_token(token)
            token.chmod(0o600)
            self.assertEqual(read_token(token), "test-token")
            token.write_text("test-token\nother")
            with self.assertRaisesRegex(ValueError, "one bearer token"):
                read_token(token)

    def test_node_remove_deletes_node_and_leftover_inbounds_with_timeout_recovery(self) -> None:
        self.rows = [{"id": 7, "name": "RU1", "guid": "old-guid"}]
        self.central_inbounds = [
            {"id": 71, "nodeId": 7, "originNodeGuid": "old-guid", "tag": "n7-tcp"},
            {"id": 72, "nodeId": None, "originNodeGuid": "old-guid", "tag": "orphan"},
            {"id": 99, "nodeId": 9, "originNodeGuid": "other", "tag": "n9-tcp"},
        ]
        deleted_inbounds = []

        def remove_call(endpoint, body=None, **kwargs):
            if endpoint == f"{NODES}/setEnable/7":
                self.assertEqual(body, {"enable": False})
                return None
            if endpoint == f"{NODES}/del/7":
                if any(r.get("nodeId") == 7 or r.get("originNodeGuid") == "old-guid" for r in self.central_inbounds):
                    raise ValueError("cannot delete node: inbounds still attached")
                self.rows = []
                raise PanelResponseUnavailable("timeout")
            if endpoint in {f"{INBOUND_DELETE}/71", f"{INBOUND_DELETE}/72"}:
                iid = int(endpoint.rsplit("/", 1)[1])
                deleted_inbounds.append(iid)
                self.central_inbounds = [row for row in self.central_inbounds if row["id"] != iid]
                if iid == 71:
                    raise PanelResponseUnavailable("timeout")
                return None
            return self.call(endpoint, body, **kwargs)

        self.api.call.side_effect = remove_call
        removal = prepare_node_remove(self.api, "RU1")
        self.assertEqual(removal.inbound_tags, ("tcp", "orphan"))
        write = Mock()
        output = StringIO()
        with redirect_stdout(output):
            apply_node_remove(self.api, removal, before_write=write)
        write.assert_called_once()
        self.assertEqual(deleted_inbounds, [71, 72])
        self.assertEqual([row["id"] for row in self.central_inbounds], [99])
        self.assertIn("Node RU1 removed.", output.getvalue())

    def test_node_remove_rejects_missing_or_transitive_or_bad_name(self) -> None:
        with self.assertRaisesRegex(ValueError, "node name"):
            prepare_node_remove(self.api, "bad name")
        self.rows = [{"id": 3, "name": "RU1", "guid": "g", "transitive": True}]
        with self.assertRaisesRegex(ValueError, "not registered"):
            prepare_node_remove(self.api, "RU1")

    def test_node_replace_migrates_clients_hosts_and_handles_timeouts(self) -> None:
        self.rows = [{"id": 5, "name": "RU1", "guid": "old-guid", "address": "old.example.org", "port": 443, "scheme": "https", "basePath": "/old/"}]
        self.central_inbounds = [
            {"id": 51, "nodeId": 5, "originNodeGuid": "old-guid", "tag": "n5-tcp", "port": 8444, "protocol": "vless",
             "streamSettings": {"network": "tcp", "security": "reality"}},
            {"id": 52, "nodeId": 5, "originNodeGuid": "old-guid", "tag": "n5-xhttp", "port": 8443, "protocol": "vless",
             "streamSettings": {"network": "xhttp", "security": "reality"}},
            {"id": 53, "nodeId": 5, "originNodeGuid": "old-guid", "tag": "n5-legacy", "port": 9999, "protocol": "vless",
             "streamSettings": {"network": "tcp", "security": "none"}},
        ]
        clients = [
            {"email": "alice", "uuid": "uuid-alice", "subId": "sub-alice", "enable": True, "inboundIds": [51, 52, 53]},
            {"email": "bob", "uuid": "uuid-bob", "subId": "sub-bob", "enable": True, "inboundIds": [51]},
            {"email": "carol", "uuid": "uuid-carol", "subId": "sub-carol", "enable": True, "inboundIds": [99]},
        ]
        next_node_id = 8
        host_groups: dict[int, list[dict]] = {}

        def replace_call(endpoint, body=None, **kwargs):
            if endpoint == f"{NODES}/setEnable/5":
                self.assertEqual(body, {"enable": False})
                return None
            if endpoint in {f"{INBOUND_DELETE}/51", f"{INBOUND_DELETE}/52", f"{INBOUND_DELETE}/53"}:
                iid = int(endpoint.rsplit("/", 1)[1])
                self.central_inbounds = [row for row in self.central_inbounds if row["id"] != iid]
                # Simulate 3x-ui deleting bob (who only had inbound 51 on this node) while keeping alice (53 left until deleted, or keep alice).
                for c in clients:
                    if iid in c["inboundIds"]:
                        c["inboundIds"].remove(iid)
                clients[:] = [c for c in clients if c["inboundIds"]]
                return None
            if endpoint == f"{NODES}/del/5":
                if any(r.get("nodeId") == 5 or r.get("originNodeGuid") == "old-guid" for r in self.central_inbounds):
                    raise ValueError("cannot delete node: inbounds still attached")
                self.rows = []
                return None
            if endpoint == f"{NODES}/add":
                settings = {k: v for k, v in body.items() if k != "apiToken"}
                self.rows = [settings | {"id": next_node_id, "hasApiToken": True, "status": "online", "guid": "parent"}]
                self.central_inbounds = [
                    {
                        "id": 81 if tag == "tcp" else 82,
                        "nodeId": next_node_id,
                        "originNodeGuid": "parent",
                        "tag": f"n{next_node_id}-{tag}",
                        "port": 8444 if tag == "tcp" else 8443,
                        "protocol": "vless",
                        "streamSettings": {"network": tag, "security": "reality"},
                    }
                    for tag in body["inboundTags"]
                ]
                return None
            if endpoint == f"{CLIENTS}/add":
                c = body["client"]
                clients.append({
                    "email": c["email"],
                    "uuid": c["id"],
                    "subId": c.get("subId"),
                    "enable": c.get("enable", True),
                    "inboundIds": list(body["inboundIds"]),
                })
                return None
            if endpoint == f"{CLIENTS}/list":
                return clients
            if endpoint.startswith(f"{CLIENTS}/") and endpoint.endswith("/attach"):
                email = endpoint.split("/")[3]
                for c in clients:
                    if c["email"] == email:
                        c["inboundIds"].extend(body["inboundIds"])
                if email == "alice":
                    raise PanelResponseUnavailable("timeout")
                return None
            if endpoint.startswith("panel/api/hosts/byInbound/"):
                iid = int(endpoint.rsplit("/", 1)[1])
                return host_groups.get(iid)
            if endpoint == "panel/api/hosts/add":
                iid = body["inboundIds"][0]
                host_groups[iid] = [body | {"groupId": f"g-{iid}", "hosts": [f"{body['hosts'][0]}:{body['port']}"]}]
                return None
            return self.call(endpoint, body, **kwargs)

        self.api.call.side_effect = replace_call
        option = node_options(NODE, "node")
        replacement = prepare_node_replace(self.api, option)
        self.assertFalse(replacement.in_place)
        self.assertNotIn("secret-example", repr(replacement))
        self.assertNotIn("uuid-alice", repr(replacement))
        self.assertEqual({k: v.tags for k, v in replacement.client_bindings.items()}, {"alice": ("legacy", "tcp", "xhttp"), "bob": ("tcp",)})
        config = validate_config({
            "role": "panel", "domain": "example.org", "email": "ops@example.org",
            "subscription_hosts": [{"node": "RU1", "address": "ru1.example.org"}],
        })
        write = Mock()
        output = StringIO()
        with redirect_stdout(output):
            apply_node_replace(self.api, replacement, before_write=write, config=config)
        self.assertGreaterEqual(write.call_count, 2)
        by_email = {c["email"]: c for c in clients}
        self.assertEqual(set(by_email["alice"]["inboundIds"]), {81, 82})
        self.assertEqual(by_email["alice"]["uuid"], "uuid-alice")
        self.assertEqual(set(by_email["bob"]["inboundIds"]), {81})
        self.assertEqual(by_email["bob"]["uuid"], "uuid-bob")
        self.assertEqual(by_email["carol"]["inboundIds"], [99])
        self.assertIn("unmapped inbound tags on node RU1 skipped: legacy", output.getvalue())
        self.assertIn("Re-attached 2 client(s) to node RU1.", output.getvalue())
        self.assertIn(82, host_groups)

    def test_node_replace_in_place_when_guid_matches_and_no_reattach(self) -> None:
        self.rows = [{
            "id": 1, "name": "RU1", "guid": "parent", "address": "ru.example.org", "port": 443,
            "scheme": "https", "basePath": "/fixture/", "hasApiToken": True, "enable": True,
            "tlsVerifyMode": "verify", "allowPrivateAddress": False, "inboundSyncMode": "selected",
            "inboundTags": ["tcp"],
        }]
        self.central_inbounds = [{"id": 11, "nodeId": 1, "originNodeGuid": "parent", "tag": "n1-tcp"}]
        option = node_options(NODE, "node")
        replacement = prepare_node_replace(self.api, option, reattach_clients=False)
        self.assertTrue(replacement.in_place)
        self.assertEqual(replacement.client_bindings, {})
        apply_node_replace(self.api, replacement)
        self.assertEqual(self.rows[0]["inboundTags"], ["tcp", "xhttp"])
        # Re-running with same config is idempotent and does not write.
        write = Mock()
        again = prepare_node_replace(self.api, option)
        apply_node_replace(self.api, again, before_write=write)
        write.assert_not_called()

    def test_node_replace_preflight_rejections(self) -> None:
        option = node_options(NODE, "node")
        with self.assertRaisesRegex(ValueError, "not registered"):
            prepare_node_replace(self.api, option)
        self.rows = [{"id": 1, "name": "RU1", "guid": "old"}]
        self.remote.side_effect = lambda url, token, ep: {"panelGuid": "master"} if ep == STATUS else REMOTE
        with self.assertRaisesRegex(ValueError, "central panel GUID"):
            prepare_node_replace(self.api, option)
        self.remote.side_effect = self.remote_call
        self.rows = [
            {"id": 1, "name": "RU1", "guid": "old"},
            {"id": 2, "name": "EN1", "guid": "parent"},
        ]
        with self.assertRaisesRegex(ValueError, "another direct registration"):
            prepare_node_replace(self.api, option)
        self.rows = [
            {"id": 1, "name": "RU1", "guid": "old"},
            {"id": 2, "name": "EN1", "guid": ""},
        ]
        with self.assertRaisesRegex(ValueError, "Cannot verify the identity"):
            prepare_node_replace(self.api, option)
        self.rows = [{"id": 1, "name": "ru1", "guid": "old"}]
        with self.assertRaisesRegex(ValueError, "ambiguous or invalid"):
            prepare_node_remove(self.api, "RU1")

    def test_node_delete_and_reattach_error_paths(self) -> None:
        self.rows = [{"id": 7, "name": "RU1", "guid": "old-guid"}]
        self.central_inbounds = [{"id": 71, "nodeId": 7, "originNodeGuid": "old-guid", "tag": "n7-tcp"}]
        self.api.call.side_effect = lambda ep, body=None, **kw: (
            None if ep in {f"{NODES}/setEnable/7", f"{INBOUND_DELETE}/71", f"{NODES}/del/7"} else self.call(ep, body, **kw)
        )
        removal = prepare_node_remove(self.api, "RU1")
        with self.assertRaisesRegex(ValueError, "did not remove synced inbounds"):
            apply_node_remove(self.api, removal)

        self.central_inbounds = []
        with self.assertRaisesRegex(ValueError, "did not remove node"):
            apply_node_remove(self.api, removal)

        # Client recreated via clients/add failing confirmation on re-attach.
        from setup3ui.panel.nodes import ClientSnapshot, _reattach_clients

        clients = [{"email": "alice", "uuid": "uuid-alice", "inboundIds": []}]
        self.central_inbounds = [{"id": 81, "nodeId": 8, "originNodeGuid": "new-guid", "tag": "n8-tcp"}]

        def client_call(ep, body=None, **kw):
            if ep == f"{CLIENTS}/list":
                return clients
            if ep in {f"{CLIENTS}/alice/attach", f"{CLIENTS}/add"}:
                return None  # Intentionally fail to persist inboundIds
            return self.call(ep, body, **kw)

        self.api.call.side_effect = client_call
        out = StringIO()
        with redirect_stdout(out):
            count = _reattach_clients(
                self.api, "RU1", {"alice": ClientSnapshot(("missing",), {"email": "alice", "id": "uuid-alice"})}, 8, "new-guid",
            )
        self.assertEqual(count, 0)
        self.assertIn("unmapped inbound tags", out.getvalue())

        with self.assertRaisesRegex(ValueError, "did not confirm re-attached inbounds"):
            _reattach_clients(
                self.api, "RU1", {"alice": ClientSnapshot(("tcp",), {"email": "alice", "id": "uuid-alice"})}, 8, "new-guid",
            )
        with self.assertRaisesRegex(ValueError, "did not confirm re-attached inbounds"):
            _reattach_clients(
                self.api, "RU1", {"recreate-fail": ClientSnapshot(("tcp",), {"email": "recreate-fail", "id": "u"})}, 8, "new-guid",
            )

    def test_adopted_renamed_inbounds_and_port_fallback(self) -> None:
        from setup3ui.panel.nodes import ClientSnapshot, NodeUpdate, _reattach_clients

        desired = {
            "name": "RU1", "address": "ru1.example.org", "port": 443, "scheme": "https",
            "basePath": "/p/", "apiToken": "tok", "enable": True, "tlsVerifyMode": "verify",
            "allowPrivateAddress": False, "inboundSyncMode": "selected",
            "inboundTags": ["in-8444-tcp", "in-8452-tcp-en2", "in-8453-xhttp-en2"],
        }
        selected_ports = {"in-8444-tcp": 8444, "in-8452-tcp-en2": 8452, "in-8453-xhttp-en2": 8453}
        row = {
            "id": 3, "name": "RU1", "guid": "guid-ru1", "status": "online", "hasApiToken": True,
            "address": "ru1.example.org", "port": 443, "scheme": "https", "basePath": "/p/",
            "enable": True, "tlsVerifyMode": "verify", "allowPrivateAddress": False, "inboundSyncMode": "selected",
            "inboundTags": [
                "in-8444-tcp", "in-8452-tcp-en2", "in-8453-xhttp-en2",
                "n3-in-8452-tcp", "n3-in-8453-tcp",
            ],
        }
        update = NodeUpdate("guid-ru1", desired, row, selected_ports)
        self.assertTrue(update.matches(row))
        # Reject extra tag for a removed port, wrong nodeId prefix, or missing base tag.
        self.assertFalse(update.matches(row | {"inboundTags": [*row["inboundTags"], "n3-in-8454-tcp"]}))
        self.assertFalse(update.matches(row | {"inboundTags": [*row["inboundTags"], "n9-in-8452-tcp"]}))
        self.assertFalse(update.matches(row | {"inboundTags": ["in-8444-tcp", "n3-in-8452-tcp", "n3-in-8453-tcp"]}))

        self.rows = [row]
        self.central_inbounds = [
            {"id": 5, "nodeId": 3, "originNodeGuid": "guid-ru1", "tag": "in-8444-tcp", "port": 8444},
            {"id": 10, "nodeId": 3, "originNodeGuid": "guid-ru1", "tag": "n3-in-8452-tcp", "port": 8452},
            {"id": 11, "nodeId": 3, "originNodeGuid": "guid-ru1", "tag": "n3-in-8453-tcp", "port": 8453},
        ]
        self.assertTrue(update.synced(self.api))

        # Wrong port breaks sync confirmation.
        self.central_inbounds[1]["port"] = 8499
        self.assertFalse(update.synced(self.api))

        # _reattach_clients falls back to unique port when adopted tag changed.
        clients = [{"email": "alice", "uuid": "uuid-alice", "inboundIds": []}]
        self.central_inbounds = [
            {"id": 82, "nodeId": 8, "originNodeGuid": "new-guid", "tag": "n8-in-8452-tcp", "port": 8452},
        ]

        def reattach_call(ep, body=None, **kw):
            if ep == f"{CLIENTS}/list":
                return clients
            if ep == f"{CLIENTS}/alice/attach":
                clients[0]["inboundIds"] = list(body["inboundIds"])
                return None
            return self.call(ep, body, **kw)

        self.api.call.side_effect = reattach_call
        count = _reattach_clients(
            self.api,
            "RU1",
            {"alice": ClientSnapshot(("n3-in-8452-tcp",), {"email": "alice", "id": "uuid-alice"}, (8452,))},
            8,
            "new-guid",
        )
        self.assertEqual(count, 1)
        self.assertEqual(clients[0]["inboundIds"], [82])
