"""Exercise transit phase planning, live blocking and proof of exit readiness."""

import json
import sqlite3
from contextlib import closing
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, call, patch

from setup3ui import ASSETS
from setup3ui.config import read_config, validate_config
from setup3ui.deploy import transit
from setup3ui.deploy.role_apply import RoleUpdate, _local_transit_tags
from setup3ui.panel.api import PanelResponseUnavailable
from setup3ui.panel.inbounds import configured_inbound_tags, verify_transit_inbounds
from setup3ui.panel.role_state import TRANSIT_PHASE, blocked_transit_plan, plan_role
from setup3ui.panel.roles import (
    TRANSIT_BLOCK_TAG, TRANSIT_ROUTE_TAG, XRAY_REVISION_PREFIX, RoleInputs, load_role_inputs, with_transit_block,
)

AUTHORITY = {"domain": "example.org", "email": "ops@example.org", "role": "transit"}
TAGS = ["client-one"]
OUTBOUND = {"tag": "fixture-exit", "protocol": "socks", "settings": {"servers": []}}
SNIFFING = {"enabled": True, "destOverride": ["http", "tls", "quic"]}
SETTINGS = {"subEnable": True}


def observation(tag: str = "fixture-exit", *, time: int = 21, alive: bool = True) -> dict:
    return {"tag": tag, "lastTryTime": time, "lastSeenTime": time, "updatedAt": time + 1, "alive": alive}


class TransitTests(TestCase):
    def setUp(self) -> None:
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.base = json.loads((ASSETS / "xray-default.json").read_text())
        self.config = validate_config(AUTHORITY | {
            "install_dir": str(self.directory), "transit": {"allow_pending_exits": True},
        })
        self.inputs = RoleInputs(outbounds=[OUTBOUND])
        self.api = Mock()
        self.api.call.return_value = [{"tag": TAGS[0], "enable": True, "sniffing": SNIFFING}]

    def prepared(self) -> transit.TransitUpdate:
        plan = plan_role(self.config, self.inputs, self.base, SETTINGS, {}, fresh=True, client_tags=TAGS)
        update = RoleUpdate(plan, self.base, SETTINGS, "https://probe.example.org/", {})
        guarded = with_transit_block(self.base, TAGS)
        staged_plan = blocked_transit_plan(plan, TAGS)
        staged = RoleUpdate(staged_plan, self.base, SETTINGS, update.outbound_test_url, {})
        return transit.TransitUpdate(update, guarded, staged, TAGS, frozenset({"fixture-exit"}), True)

    def test_only_positive_fresh_observation_for_a_configured_exit_is_accepted(self) -> None:
        exits = frozenset({"fixture-exit"})
        self.assertFalse(transit._fresh_observation(None, exits, 20))
        rejected = [
            "malformed", observation("unexpected"), observation(time=20), observation(alive=False),
            observation() | {"lastSeenTime": 20}, observation() | {"lastTryTime": "21"},
            observation() | {"updatedAt": 20},
        ]
        self.assertFalse(transit._fresh_observation(rejected, exits, 20))
        self.assertTrue(transit._fresh_observation([*rejected, observation()], exits, 20))

    def test_unavailable_metrics_and_stale_reports_are_retried(self) -> None:
        self.api.call.side_effect = [PanelResponseUnavailable("fixture"), [observation(time=20)], [observation()]]
        with (
            patch.object(transit.time, "monotonic", side_effect=[0, 0, 1, 1, 2, 2, 3]),
            patch.object(transit.time, "sleep") as sleep,
        ):
            self.assertTrue(transit._wait_for_exit(self.api, frozenset({"fixture-exit"}), 20))
        self.assertEqual(sleep.call_count, 2)
        self.assertEqual(self.api.call.call_count, 3)

    def test_exit_observation_must_arrive_before_the_poll_deadline(self) -> None:
        for finished_at, accepted in ((44.9, True), (45.0, False), (54.0, False)):
            with self.subTest(finished_at=finished_at):
                self.api.call.reset_mock()
                self.api.call.return_value = [observation()]
                with (
                    patch.object(transit.time, "monotonic", side_effect=[0, 44, finished_at]),
                    patch.object(transit.time, "sleep") as sleep,
                ):
                    self.assertIs(transit._wait_for_exit(self.api, frozenset({"fixture-exit"}), 20), accepted)
                self.api.call.assert_called_once_with(transit.OBSERVATORY, sensitive=True)
                sleep.assert_not_called()

    def test_activation_writes_block_before_enabling_and_opens_only_after_result(self) -> None:
        prepared = self.prepared()
        events = []

        def write(_api, _current, desired, *, outbound_test_url, before_write):
            events.append(desired["routing"]["rules"][1].get("ruleTag"))

        def verify(_api, _tags):
            events.append("verified")

        def enable():
            events.append("enabled")

        def observe(_api, exits, _since):
            self.assertEqual(exits, frozenset({"fixture-exit"}))
            events.append("observed")
            return True

        self.api.call.return_value = [{"tag": TAGS[0], "enable": True, "sniffing": json.dumps(SNIFFING)}]
        with (
            patch.object(transit, "write_xray", write),
            patch.object(transit, "verify_blocked", verify),
            patch.object(transit, "verify_running_xray") as verify_runtime,
            patch.object(transit, "_wait_for_exit", observe),
            patch.object(transit, "write_role") as write_role,
        ):
            result = transit.apply_transit(self.directory, self.api, prepared, enable_clients=enable)
        self.assertEqual(events, [
            TRANSIT_BLOCK_TAG, "verified", "enabled", "verified", TRANSIT_BLOCK_TAG, "verified", "observed", None,
        ])
        self.assertEqual(result.plan.state[TRANSIT_PHASE], "active")
        self.assertEqual(result.plan.template["routing"]["rules"][-1]["ruleTag"], TRANSIT_ROUTE_TAG)
        completed = write_role.call_args.args[2]
        self.assertFalse(completed.changes_xray)
        verify_runtime.assert_called_once_with(self.directory, prepared.staged.plan.template, role="transit")

    def test_timeout_preserves_staged_config_but_never_writes_active_rule_by_itself(self) -> None:
        prepared = self.prepared()
        with (
            patch.object(transit, "write_xray") as write,
            patch.object(transit, "verify_blocked"),
            patch.object(transit, "verify_running_xray"),
            patch.object(transit, "_wait_for_exit", return_value=False),
            self.assertRaises(transit.TransitActivationTimeout) as raised,
        ):
            transit.apply_transit(self.directory, self.api, prepared)
        self.assertEqual(raised.exception.pending.plan.state[TRANSIT_PHASE], "blocked")
        self.assertEqual(raised.exception.pending.plan.template["routing"]["rules"][1]["ruleTag"], TRANSIT_BLOCK_TAG)
        self.assertEqual(write.call_count, 2)

    def test_pending_and_managed_exits_for_active_transit(self) -> None:
        manual = {"tag": "manual-out", "protocol": "freedom"}
        self.base["outbounds"].append(manual)
        pending = plan_role(self.config, RoleInputs(), self.base, SETTINGS, {}, fresh=True, client_tags=TAGS)
        self.assertEqual(pending.state[TRANSIT_PHASE], "blocked")
        self.assertEqual(pending.template["routing"]["rules"][1]["ruleTag"], TRANSIT_BLOCK_TAG)
        initial = plan_role(
            self.config, self.inputs, pending.template, SETTINGS, pending.state, client_tags=TAGS,
        )
        with self.assertRaisesRegex(ValueError, "active transit requires"):
            plan_role(self.config, RoleInputs(), initial.template, SETTINGS, initial.state, client_tags=TAGS)
        second = {"tag": "new-exit", "protocol": "freedom"}
        replacement = plan_role(
            self.config, RoleInputs(outbounds=[second]), initial.template, SETTINGS, initial.state, client_tags=TAGS,
        )
        self.assertIn(manual, replacement.template["outbounds"])
        self.assertIn(second, replacement.template["outbounds"])
        self.assertNotIn(OUTBOUND, replacement.template["outbounds"])
        self.assertEqual(replacement.template["observatory"]["subjectSelector"], ["new-exit"])
        self.assertEqual(replacement.template["routing"]["balancers"][0]["selector"], ["new-exit"])
        drifted = deepcopy(initial.template)
        drifted["outbounds"][-1]["settings"]["mux"] = True
        with self.assertRaisesRegex(ValueError, "force-role-conflicts"):
            plan_role(self.config, self.inputs, drifted, SETTINGS, initial.state, client_tags=TAGS)

    def test_checks_runtime_block_and_sniffing_without_editing_inbounds(self) -> None:
        self.api.call.side_effect = [{"outboundTag": "blocked"}, {"outboundTag": "direct"}]
        transit.verify_blocked(self.api, TAGS)
        self.assertEqual(self.api.call.call_args, call(
            transit.ROUTE_TEST,
            {"ip": "1.1.1.1", "inboundTag": TAGS[0], "port": 443, "network": "tcp"},
            form=True, sensitive=True,
        ))
        with self.assertRaisesRegex(ValueError, "did not confirm"):
            transit.verify_blocked(self.api, TAGS)
        entry = {"tag": TAGS[0], "enable": True, "sniffing": SNIFFING}
        other = entry | {"tag": "second-client"}
        verify_transit_inbounds([entry, other], [*TAGS, "second-client"])
        for record in (entry | {"enable": False}, entry | {"nodeId": 1}, entry | {"tag": "other"}):
            with self.assertRaisesRegex(ValueError, "'client-one' is missing, disabled or remote"):
                verify_transit_inbounds([record], TAGS)
        for sniffing in ("invalid", {"enabled": False}, {"enabled": True, "destOverride": ["http"]}):
            with self.assertRaisesRegex(ValueError, "'second-client' must enable sniffing"):
                verify_transit_inbounds([entry, other | {"sniffing": sniffing}], [*TAGS, "second-client"])
        self.assertTrue(configured_inbound_tags(self.config, verify_sniffing=True))

    def test_router_startup_retries_until_a_real_block_is_verified(self) -> None:
        self.api.call.side_effect = [ValueError("router starting"), {"outboundTag": "blocked"}]
        with patch.object(transit.time, "sleep") as sleep:
            transit.verify_blocked(self.api, TAGS)
        sleep.assert_called_once()
        self.api.call.side_effect = PanelResponseUnavailable("router unavailable")
        with (
            patch.object(transit, "ROUTER_TIMEOUT", 0),
            self.assertRaisesRegex(ValueError, "could not verify the transit client block"),
        ):
            transit.verify_blocked(self.api, TAGS)

    def test_read_only_preview_verifies_installed_inbound_tags_and_sniffing(self) -> None:
        database = self.directory / "panel.db"
        tags = configured_inbound_tags(self.config)
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("CREATE TABLE inbounds (tag TEXT, enable INTEGER, sniffing TEXT, node_id INTEGER, protocol TEXT)")
            db.executemany("INSERT INTO inbounds VALUES (?, 1, ?, NULL, 'vless')", [(tag, json.dumps(SNIFFING)) for tag in tags])
        before = database.read_bytes()
        self.assertEqual(_local_transit_tags(database, self.config), tags)
        self.assertEqual(database.read_bytes(), before)
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("DROP TABLE inbounds")
        with self.assertRaisesRegex(ValueError, "Could not read the configured transit inbounds"):
            _local_transit_tags(database, self.config)

    def test_transit_routing_file_cannot_claim_generated_rule_tags(self) -> None:
        routing = self.directory / "routing.json"
        for tag in (TRANSIT_BLOCK_TAG, XRAY_REVISION_PREFIX + "custom"):
            with self.subTest(tag=tag):
                routing.write_text(json.dumps({"rules": [
                    {"ruleTag": tag, "inboundTag": TAGS, "outboundTag": "blocked"},
                ]}))
                with self.assertRaisesRegex(ValueError, "ruleTag reserved"):
                    load_role_inputs(self.config | {"routing_file": str(routing)})

    def test_restore_can_read_transit_yaml_without_activation_parameters(self) -> None:
        path = self.directory / "config.yml"
        path.write_text("role: transit\ndomain: example.org\nemail: ops@example.org\n")
        with self.assertRaisesRegex(ValueError, "requires outbound files"):
            read_config(path, False)
        config = read_config(path, False, restoring=True)
        self.assertEqual(config["transit"], {"outbound_files": [], "warp_outbound_files": [], "allow_pending_exits": False})
