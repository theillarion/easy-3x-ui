"""Apply roles against an isolated 3x-ui v3.11.0 and exercise its running services."""

import base64
import hashlib
import json
import os
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import time
from contextlib import chdir, closing, redirect_stderr, redirect_stdout
from io import StringIO
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
from threading import Thread
from uuid import uuid4

import yaml

from role_dns_fixture import DIRECT_ANSWER, DIRECT_DNS, DOMESTIC, OUTSIDE, OVERLAP, PROXY_ANSWER, PROXY_DNS
from role_dns_fixture import RoleDNSFixture, query_a

from setup3ui import ASSETS, cli
from setup3ui.config import port_plan, read_config, validate_config
from setup3ui.deploy import install, lifecycle, reconfigure, role_apply, transit
from setup3ui.deploy.managed import ROLE_STATE_FILE, backup_installation, compose
from setup3ui.deploy.role_apply import SETTING_READ, SETTING_UPDATE, XRAY_READ, XRAY_UPDATE
from setup3ui.host.docker import docker
from setup3ui.panel.api import PanelAPI, _LoopbackHTTPS
from setup3ui.panel.inbounds import configured_inbound_tags
from setup3ui.panel.restore import restore_panel, settings
from setup3ui.panel import roles

AUTH = {"admin_username": "fixture-admin", "admin_password": "fixture-only-password"}
PANEL = "master.example.org"
SUB = "gateway.example.org"


def free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


class RuntimeRoleTests(TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="role-runtime-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.directory = self.root / "install"
        self.certs = self.directory / "certs" / "live" / PANEL
        self.chain = self.root / "tls.crt"
        self.key = self.root / "tls.key"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-keyout", str(self.key), "-out", str(self.chain), "-subj", f"/CN={PANEL}",
            "-addext", f"subjectAltName=DNS:{PANEL},DNS:{SUB},DNS:transit.example.org,DNS:exit.example.org",
        ], check=True, capture_output=True)
        self.enterContext(patch.dict(os.environ, {"SSL_CERT_FILE": str(self.chain)}))
        for name in (
            "prepare_docker", "check_host", "check_dns", "grant_installation_access", "install_renewal_timer",
        ):
            self.enterContext(patch.object(install, name))
        self.enterContext(patch.object(install, "discover_panels", return_value=[]))
        self.enterContext(patch.object(install, "issue_certificate", self.issue))
        self.enterContext(patch.object(reconfigure, "check_dns"))
        self.enterContext(patch.object(reconfigure, "tcp_listeners", return_value=[]))
        self.enterContext(redirect_stdout(StringIO()))
        self.addCleanup(self.clean_installation)

    def clean_installation(self) -> None:
        if (self.directory / "compose.yml").is_file():
            compose(self.directory, "down", "--remove-orphans")

    def issue(self, *_args) -> None:
        self.certs.mkdir(parents=True)
        (self.certs / "fullchain.pem").write_bytes(self.chain.read_bytes())
        (self.certs / "privkey.pem").write_bytes(self.key.read_bytes())

    def install_role(self, role: str, **overrides) -> dict:
        panel_port, sub_port = free_port(), free_port()
        while panel_port == sub_port:
            sub_port = free_port()
        config = validate_config({
            "role": role, "domain": "example.org", "email": "ops@example.org", "https": "certbot",
            "install_dir": str(self.directory), "panel_port": panel_port, "subscription_port": sub_port,
            "reality": False, "direct_xhttp": False, "nftguard": {"enabled": False},
        } | AUTH | overrides)
        install.install(config, port_plan(config), interactive=False)
        return self.saved_config()

    def saved_config(self) -> dict:
        return read_config(self.directory / "config.yml", False, installed=True)

    def database(self) -> dict[str, str]:
        return settings(self.directory / "db" / "x-ui.db")

    def api(self, config: dict) -> PanelAPI:
        api = PanelAPI(PANEL, config["panel_port"], self.database()["webBasePath"])
        api.login(AUTH["admin_username"], AUTH["admin_password"])
        return api

    def make_transit_job(self, *, pending: bool = False) -> tuple[Path, str, int, dict]:
        class ProbeHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(204)
                self.end_headers()

            def log_message(self, *_args) -> None:
                pass

        probe = ThreadingHTTPServer(("127.0.0.1", 0), ProbeHandler)
        thread = Thread(target=probe.serve_forever, daemon=True)
        thread.start()

        def stop_probe() -> None:
            probe.shutdown()
            probe.server_close()
            thread.join()

        self.addCleanup(stop_probe)
        self.enterContext(patch.object(roles, "TRANSIT_PROBE_URL", f"http://127.0.0.1:{probe.server_port}/probe"))
        self.enterContext(patch.object(transit, "POLL_INTERVAL", 0.2))
        outbound_path = self.root / "outbound.json"
        exit_port = free_port()
        exit_tag = "test-exit"
        outbound_path.write_text(json.dumps({
            "tag": exit_tag,
            "protocol": "socks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": exit_port}]},
        }))
        config = {
            "reality": True, "reality_port": free_port(),
            "transit": {"allow_pending_exits": pending, "outbound_files": [] if pending else [str(outbound_path)]},
        }
        return outbound_path, exit_tag, exit_port, config

    def start_exit(self, port: int, *, fixture_hostname: str | None = None) -> str:
        fixture = self.root / f"exit-{port}.json"
        config = {
            "inbounds": [{"port": port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": True}}],
            "outbounds": [{"protocol": "freedom"}],
        }
        if fixture_hostname:
            config["dns"] = {"hosts": {fixture_hostname: "127.0.0.1"}}
            config["outbounds"][0]["settings"] = {"domainStrategy": "UseIPv4"}
        fixture.write_text(json.dumps(config))
        name = "role-fixture-exit-" + self.root.name
        docker(
            "run", "-d", "--name", name, "--network", "host",
            "--mount", f"type=bind,source={fixture},target=/fixture.json,readonly",
            "--entrypoint", "/bin/sh", "ghcr.io/mhsanaei/3x-ui:latest", "-ec",
            'set -- /app/bin/xray-linux-*; exec "$1" run -config /fixture.json',
            capture=True,
        )
        self.addCleanup(docker, "rm", "-f", name, capture=True)
        return name

    @staticmethod
    def route(api: PanelAPI, tag: str, *, ip: str = "1.1.1.1") -> str:
        result = api.call(
            transit.ROUTE_TEST, {"ip": ip, "inboundTag": tag, "port": 443, "network": "tcp"},
            form=True,
        )
        return result["outboundTag"]

    def wait_for_route(self, api: PanelAPI, tag: str, expected: str) -> None:
        for _ in range(50):
            if self.route(api, tag) == expected:
                return
            time.sleep(0.2)
        self.assertEqual(self.route(api, tag), expected)

    def live_rules(self) -> list[tuple[str, str]]:
        """Read rule tags and targets from the running Xray core itself."""
        runtime = json.loads(compose(
            self.directory, "exec", "-T", "panel", "cat", "/app/bin/config.json", capture=True, timeout=3,
        ).stdout)
        api_port, = (item["port"] for item in runtime["inbounds"] if item.get("tag") == "api")
        report = compose(
            self.directory, "exec", "-T", "panel", "/bin/sh", "-ec",
            'server="$1"; set -- /app/bin/xray-linux-*; exec "$1" api lsrules --server="$server" --timeout=2',
            "sh", f"127.0.0.1:{api_port}", capture=True, timeout=3,
        ).stdout
        return [(rule.get("ruleTag", ""), rule.get("tag", "")) for rule in json.loads(report)["rules"]]

    def test_panel_applies_and_reloads_actual_json_subscription(self) -> None:
        routing = self.root / "client-routing.json"
        rules = {
            "Name": "fixture", "DirectSites": ["domain:local.example.org"],
            "ProxySites": [], "BlockSites": [], "RouteOrder": "block-proxy-direct", "DomainStrategy": "IPIfNonMatch",
        }
        routing.write_text(json.dumps(rules), encoding="utf-8")
        config = self.install_role("panel", panel={"sub_json_routing_rules": str(routing)})
        api = self.api(config)
        response = api.call(SETTING_READ, {})
        response.update(subTitle="Fixture profile title", smtpPassword="fixture-smtp-secret")
        api.call(SETTING_UPDATE, response, sensitive=True)
        subscriber = "fixture-subscription"
        inbound = {
            "remark": "fixture-inbound", "enable": True, "listen": "127.0.0.1", "port": free_port(),
            "protocol": "vless", "expiryTime": 0,
            "settings": {
                "decryption": "none", "clients": [{
                    "id": str(uuid4()), "email": "fixture-client", "enable": True, "subId": subscriber,
                }],
            },
            "streamSettings": {"network": "tcp", "security": "none"},
            "sniffing": {"enabled": False, "destOverride": []},
        }
        api.call("panel/api/inbounds/add", inbound)
        rows = self.database()
        path = (rows.get("subJsonPath") or "/json/") + subscriber + "?view=raw"

        def fetch_profile() -> str:
            with closing(_LoopbackHTTPS(SUB, config["subscription_port"])) as connection:
                connection.request("GET", path)
                with connection.getresponse() as profile:
                    self.assertEqual(profile.status, 200)
                    return json.dumps(json.loads(profile.read()))

        body = fetch_profile()
        self.assertIn("domain:local.example.org", body)
        rules["DirectSites"] = ["domain:changed.example.org"]
        routing.write_text(json.dumps(rules), encoding="utf-8")
        reconfigure.apply_config(self.directory, config, config, AUTH, interactive=False)
        body = fetch_profile()
        self.assertIn("domain:changed.example.org", body)
        self.assertNotIn("domain:local.example.org", body)
        rows = self.database()
        self.assertEqual(rows["subTitle"], "Fixture profile title")
        self.assertEqual(rows["smtpPassword"], "fixture-smtp-secret")
        self.assertNotIn("fixture-smtp-secret", (self.directory / ROLE_STATE_FILE).read_text())
        self.assertTrue(rows["subJsonURI"].startswith(f"https://{SUB}:{config['subscription_port']}/"))
        disabled = config | {"subscription_enabled": False}
        reconfigure.apply_config(self.directory, config, disabled, AUTH, interactive=False)
        self.assertEqual(self.database()["subEnable"], "false")
        lifecycle._panel_health(self.directory, disabled)

    def test_panel_reset_reapplies_role_and_offline_restore_clears_ownership(self) -> None:
        config = self.install_role("panel")
        initial = self.database()
        state = self.directory / ROLE_STATE_FILE
        previous_state = state.read_bytes()
        source = backup_installation(self.directory) / "x-ui.db"
        with closing(sqlite3.connect(source)) as db, db:
            db.execute("UPDATE settings SET value = 'false' WHERE key = 'subEnable'")
            for key, value in (
                ("twoFactorEnable", "true"), ("twoFactorToken", "JBSWY3DPEHPK3PXP"),
            ):
                db.execute("DELETE FROM settings WHERE key = ?", (key,))
                db.execute("INSERT INTO settings (key, value) VALUES (?, ?)", (key, value))
        fixture_contents = source.read_bytes()

        lifecycle.reset(self.directory, config, AUTH, interactive=False)
        reset = self.database()
        self.assertNotEqual(reset["webBasePath"], initial["webBasePath"])
        self.assertEqual(reset["subJsonEnable"], "true")
        self.assertEqual(reset["subJsonRoutingRules"], initial["subJsonRoutingRules"])
        self.assertEqual(json.loads(state.read_text())["role"], "panel")

        finish_role = lifecycle.finish_role

        def fail_after_apply(*args) -> None:
            finish_role(*args)
            state.write_text('{"fixture":"partial"}')
            raise ValueError("fixture reset failure after applying role")

        state_before_failure = state.read_bytes()
        with (
            patch.object(lifecycle, "finish_role", fail_after_apply),
            self.assertRaisesRegex(ValueError, "fixture reset failure after applying role"),
        ):
            lifecycle.reset(self.directory, config, AUTH, interactive=False)
        self.assertEqual(self.database()["webBasePath"], reset["webBasePath"])
        self.assertEqual(self.database()["subJsonRoutingRules"], reset["subJsonRoutingRules"])
        self.assertEqual(state.read_bytes(), state_before_failure)

        with patch.object(PanelAPI, "login", side_effect=AssertionError("restore must stay offline")):
            backup = restore_panel(self.directory, config, source)
        restored = self.database()
        self.assertEqual(source.read_bytes(), fixture_contents)
        self.assertEqual(restored["webBasePath"], reset["webBasePath"])
        self.assertEqual(restored["subEnable"], "false")
        self.assertEqual(restored["subJsonRoutingRules"], initial["subJsonRoutingRules"])
        self.assertEqual(restored["xrayTemplateConfig"], initial["xrayTemplateConfig"])
        self.assertEqual(restored["twoFactorEnable"], "true")
        self.assertEqual(restored["twoFactorToken"], "JBSWY3DPEHPK3PXP")
        self.assertEqual((backup / ROLE_STATE_FILE).read_bytes(), state_before_failure)
        self.assertFalse(state.exists())
        self.assertEqual(json.loads(previous_state)["role"], "panel")
        lifecycle._panel_health(self.directory, config)

    def test_central_json_subscription_includes_nodes_with_local_listeners_off(self) -> None:
        _, _, _, transit_options = self.make_transit_job(pending=True)
        central_dir = self.directory
        network = f"role-nodes-{self.root.name}"
        docker("network", "create", "--internal", network, capture=True)
        self.addCleanup(docker, "network", "rm", network, capture=True)
        nodes = []
        for role, overrides in (("transit", transit_options), ("exit", {})):
            hostname = f"{role}.example.org"
            self.directory = self.root / role
            self.certs = self.directory / "certs" / "live" / hostname
            try:
                config = self.install_role(role, **overrides, panel_domain=hostname, subscription_enabled=False)
                lifecycle._panel_health(self.directory, config)
                token_output = StringIO()
                with redirect_stdout(token_output):
                    lifecycle.rotate_token(self.directory, config, "central-fixture")
                token = token_output.getvalue().split("Node API token: ", 1)[1].strip()
                base_path = self.database()["webBasePath"]
            finally:
                self.clean_installation()
            name = f"{network}-{role}"
            docker(
                "run", "-d", "--name", name, "--network", network,
                "--mount", f"type=bind,source={self.directory / 'db'},target=/etc/x-ui",
                "--mount", f"type=bind,source={self.directory / 'certs'},target=/certs,readonly",
                "-e", "XUI_ENABLE_FAIL2BAN=false", "ghcr.io/mhsanaei/3x-ui:latest", capture=True,
            )
            self.addCleanup(docker, "rm", "-f", name, capture=True)
            address = docker(
                "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                name, capture=True,
            ).stdout.strip()
            nodes.append((role, config, token, base_path, address))

        self.directory = central_dir
        self.certs = central_dir / "certs" / "live" / PANEL
        render_compose = install.render_compose

        def include_fixture_dns(config):
            definition = yaml.safe_load(render_compose(config))
            definition["services"]["panel"]["extra_hosts"] = [
                f"{node_config['panel_domain']}:{address}" for _, node_config, _, _, address in nodes
            ]
            return yaml.safe_dump(definition, sort_keys=False)

        with patch.object(install, "render_compose", include_fixture_dns):
            config = self.install_role("panel")
        api = self.api(config)
        cert_der = ssl.PEM_cert_to_DER_cert(self.chain.read_text())
        pin = base64.b64encode(hashlib.sha256(cert_der).digest()).decode()
        subscriber = "fixture-central-subscription"
        client_ids = {}
        for role, node_config, token, base_path, address in nodes:
            node = api.call("panel/api/nodes/add", {
                "name": role, "address": node_config["panel_domain"], "port": node_config["panel_port"],
                "basePath": base_path, "apiToken": token, "enable": True, "allowPrivateAddress": True,
                "tlsVerifyMode": "pin", "pinnedCertSha256": pin,
            })
            client_ids[role] = str(uuid4())
            api.call("panel/api/inbounds/add", {
                "remark": role, "enable": True, "listen": "", "port": free_port(),
                "protocol": "vless", "nodeId": node["id"],
                "settings": {"decryption": "none", "clients": [{
                    "id": client_ids[role], "email": f"fixture-{role}", "enable": True, "subId": subscriber,
                }]},
                "streamSettings": {"network": "tcp", "security": "none"},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            })
            with self.assertRaises(ConnectionRefusedError):
                socket.create_connection((address, node_config["subscription_port"]), timeout=2).close()
        path = (self.database().get("subJsonPath") or "/json/") + subscriber + "?view=raw"
        with closing(_LoopbackHTTPS(SUB, config["subscription_port"])) as connection:
            connection.request("GET", path)
            with connection.getresponse() as profile:
                self.assertEqual(profile.status, 200)
                body = json.dumps(json.loads(profile.read()))
        for role, client_id in client_ids.items():
            with self.subTest(role=role):
                self.assertIn(client_id, body)

    def test_transit_install_from_preserves_template_and_two_factor_offline(self) -> None:
        _, _, _, overrides = self.make_transit_job(pending=True)
        source_config = self.install_role("transit", **overrides, subscription_enabled=False)
        source = backup_installation(self.directory) / "x-ui.db"
        with closing(sqlite3.connect(source)) as db, db:
            for key, value in (("twoFactorEnable", "true"), ("twoFactorToken", "JBSWY3DPEHPK3PXP")):
                db.execute("DELETE FROM settings WHERE key = ?", (key,))
                db.execute("INSERT INTO settings (key, value) VALUES (?, ?)", (key, value))
        original = settings(source)
        self.clean_installation()
        self.directory = self.root / "restored"
        self.certs = self.directory / "certs" / "live" / PANEL
        job = self.root / "restore.yml"
        job.write_text(yaml.safe_dump({
            "role": "transit", "https": "certbot", "install_dir": str(self.directory),
            "domain": "example.org", "email": "ops@example.org", "panel_port": free_port(),
            "subscription_port": free_port(), "reality": True, "reality_port": source_config["reality_port"],
            "nftguard": {"enabled": False},
        }))
        with patch.object(PanelAPI, "login", side_effect=AssertionError("install --from must stay offline")):
            cli.main(["install", "--from", str(source), "--config", str(job)])
        restored = self.database()
        for key in ("xrayTemplateConfig", "twoFactorEnable", "twoFactorToken", "webBasePath", "subEnable"):
            with self.subTest(key=key):
                self.assertEqual(restored[key], original[key])
        self.assertEqual(restored["subEnable"], "false")
        self.assertFalse((self.directory / ROLE_STATE_FILE).exists())
        self.assertEqual(self.saved_config()["role"], "transit")

    def test_exit_apply_keeps_manual_kz_and_changes_the_running_router(self) -> None:
        config = self.install_role("exit", subscription_enabled=False)
        self.assertEqual(self.database()["subEnable"], "false")
        api = self.api(config)
        current = json.loads(api.call(XRAY_READ, {}))
        template = current["xraySetting"]
        private, bittorrent = template["routing"]["rules"][1:3]
        private.update(ruleTag="existing-private", comment="private network rule")
        bittorrent.update(ruleTag="existing-bittorrent", comment="torrent rule")
        template["outbounds"].append({"tag": "kz", "protocol": "freedom", "settings": {}})
        manual = {"type": "field", "inboundTag": ["DIRECT3"], "outboundTag": "kz"}
        blocked = {"type": "field", "domain": ["domain:blocked.example.org"], "outboundTag": "blocked"}
        disabled = blocked | {"enabled": False, "ruleTag": "disabled-manual"}
        template["routing"]["rules"].extend([disabled, manual])
        probe = "https://probe.example.org/check"
        api.call(XRAY_UPDATE, {"xraySetting": json.dumps(template), "outboundTestUrl": probe}, form=True)
        routing = self.root / "exit-routing.json"
        routing.write_text(json.dumps({"rules": [blocked]}), encoding="utf-8")
        desired = config | {"routing_file": str(routing)}
        reconfigure.apply_config(self.directory, config, desired, AUTH, interactive=False)
        state = json.loads((self.directory / ROLE_STATE_FILE).read_text())
        result = json.loads(api.call(XRAY_READ, {}))
        self.assertEqual(result["outboundTestUrl"], probe)
        self.assertEqual(result["xraySetting"]["routing"]["rules"][1:3], [private, bittorrent])
        self.assertEqual(result["xraySetting"]["routing"]["rules"][-1], manual)
        self.assertIn(disabled, result["xraySetting"]["routing"]["rules"])
        self.assertEqual(result["xraySetting"]["outbounds"][0]["tag"], "direct")
        self.assertEqual(result["xraySetting"]["outbounds"][-1]["tag"], "kz")
        self.assertEqual(state["role"], "exit")
        for domain, target in (("blocked.example.org", "blocked"), ("unmatched.example.org", "kz")):
            with self.subTest(domain=domain):
                observed = api.call("panel/api/xray/routeTest", {
                    "domain": domain, "inboundTag": "DIRECT3", "port": 443, "network": "tcp",
                }, form=True)
                self.assertEqual(observed["outboundTag"], target)

        # The public repeat install must diagnose a GUI edit even if --force ignores YAML fields.
        current = result["xraySetting"]
        next(rule for rule in current["routing"]["rules"] if rule.get("domain") == ["domain:blocked.example.org"])[
            "outboundTag"
        ] = "direct"
        api.call(XRAY_UPDATE, {"xraySetting": json.dumps(current), "outboundTestUrl": probe}, form=True)
        local_preset = self.directory / "presets/exit/dns.json"
        local_preset.write_text(json.dumps({"servers": [{"address": "1.1.1.1"}]}))
        job = self.root / "install.yml"
        job.write_text(yaml.safe_dump(desired | AUTH))
        other_directory = self.root / "other-cwd"
        other_directory.mkdir()
        with chdir(other_directory):
            before = self.database()["xrayTemplateConfig"]
            with self.assertRaises(SystemExit) as rejected:
                cli.main(["install", "--config", str(job), "--force"])
            self.assertEqual(rejected.exception.code, 1)
            self.assertEqual(self.database()["xrayTemplateConfig"], before)
            cli.main(["install", "--config", str(job), "--force-role-conflicts"])
        router = json.loads(self.database()["xrayTemplateConfig"])
        self.assertEqual(router["dns"]["servers"], [{"address": "1.1.1.1"}])
        self.assertEqual(router["routing"]["rules"][-1], manual)
        result = api.call(transit.ROUTE_TEST, {"domain": "blocked.example.org", "inboundTag": "DIRECT3"}, form=True)
        self.assertEqual(result["outboundTag"], "blocked")

    def test_reported_restart_with_stale_running_xray_fails_and_rolls_back(self) -> None:
        routing = self.root / "stale-routing.json"
        blocked_domain = "before-restart.example.org"
        rule = {"type": "field", "ruleTag": "stable-fixture-route", "outboundTag": "blocked"}
        routing.write_text(json.dumps({"rules": [rule | {"domain": [f"domain:{blocked_domain}"]}]}))
        config = self.install_role("exit", subscription_enabled=False, routing_file=str(routing))
        state = self.directory / ROLE_STATE_FILE
        before = (self.database()["xrayTemplateConfig"], state.read_bytes(), self.saved_config())
        original_rules = self.live_rules()
        runtime = json.loads(compose(
            self.directory, "exec", "-T", "panel", "cat", "/app/bin/config.json", capture=True,
        ).stdout)
        routing.write_text(json.dumps({"rules": [
            rule | {"domain": ["domain:stale.example.org"]},
        ]}), encoding="utf-8")
        job = self.root / "stale.yml"
        job.write_text(yaml.safe_dump(config | {"routing_file": str(routing)} | AUTH))
        original_call = PanelAPI.call
        requests: list[str] = []
        reported: dict[str, object] = {}

        def persisted_without_relaunch(self_api, endpoint, body=None, **flags):
            # Both stored files are current, but the old process still serves the API.
            if endpoint == role_apply.XRAY_UPDATE:
                with closing(sqlite3.connect(self.directory / "db" / "x-ui.db", timeout=5)) as db, db:
                    for key, value in (
                        ("xrayTemplateConfig", body["xraySetting"]), ("xrayOutboundTestUrl", body["outboundTestUrl"]),
                    ):
                        db.execute("UPDATE settings SET value = ? WHERE key = ?", (value, key))
                runtime["routing"] = json.loads(body["xraySetting"])["routing"]
                compose(
                    self.directory, "exec", "-T", "panel", "/bin/sh", "-ec", "cat > /app/bin/config.json",
                    input_text=json.dumps(runtime), capture=True,
                )
                requests.append(endpoint)
                return None
            if endpoint == role_apply.XRAY_RESTART:
                requests.append(endpoint)
                reported["saved"] = self.database()["xrayTemplateConfig"]
                reported["live"] = self.live_rules()
                return None
            return original_call(self_api, endpoint, body, **flags)

        output, errors = StringIO(), StringIO()
        with (
            patch.object(PanelAPI, "call", persisted_without_relaunch),
            patch.object(role_apply, "XRAY_RUNTIME_TIMEOUT", 4.0, create=True),
            redirect_stdout(output),
            redirect_stderr(errors),
        ):
            with self.assertRaises(SystemExit) as rejected:
                cli.main(["install", "--config", str(job)])
        self.assertEqual(rejected.exception.code, 1)
        self.assertIn("running Xray configuration does not match", errors.getvalue())
        self.assertEqual(requests, [role_apply.XRAY_UPDATE, role_apply.XRAY_RESTART])
        self.assertIn("stale.example.org", reported["saved"])
        self.assertEqual(reported["live"], original_rules)
        reported_revision, = (
            tag for tag, _ in original_rules if tag.startswith(role_apply.XRAY_REVISION_PREFIX)
        )
        saved_revision, = (
            rule["ruleTag"] for rule in runtime["routing"]["rules"]
            if rule.get("ruleTag", "").startswith(role_apply.XRAY_REVISION_PREFIX)
        )
        self.assertNotEqual(reported_revision, saved_revision)
        self.assertIn("Previous installation restored", output.getvalue())
        self.assertEqual((self.database()["xrayTemplateConfig"], state.read_bytes(), self.saved_config()), before)
        self.assertEqual(self.live_rules(), original_rules)
        observed = self.api(config).call(transit.ROUTE_TEST, {"domain": blocked_domain, "port": 443}, form=True)
        self.assertEqual((observed["matched"], observed["outboundTag"]), (True, "blocked"))

    def test_exit_resolves_yandex_ip_then_uses_default_direct_for_unmatched_host(self) -> None:
        preset = json.loads((ASSETS / "presets/transit/dns.json").read_text())
        fixture = RoleDNSFixture(self, self.root, preset)
        fixture.path.write_text(json.dumps({
            "disableCache": True, "queryStrategy": "UseIPv4",
            "servers": [
                {"address": f"tcp://{DIRECT_DNS}:53", "domains": [f"full:{DOMESTIC}"],
                 "skipFallback": True, "finalQuery": True},
                f"tcp://{PROXY_DNS}:53",
            ],
        }))
        config = self.install_role("exit", dns_file=str(fixture.path))
        api = self.api(config)
        runtime = json.loads(api.call(XRAY_READ, {}))["xraySetting"]
        curated = json.loads((ASSETS / "presets/exit/ru-curated.json").read_text())
        self.assertIn(curated, [rule.get("domain") for rule in runtime["routing"]["rules"]])
        self.assertEqual(runtime["routing"]["domainStrategy"], "IPIfNonMatch")
        for domain, expected in ((DOMESTIC, "blocked"), (OUTSIDE, "")):
            with self.subTest(domain=domain):
                route = api.call(transit.ROUTE_TEST, {"domain": domain, "port": 443}, form=True)
                self.assertEqual(route["outboundTag"], expected)
                self.assertEqual(route["matched"], bool(expected))
        self.assertEqual(runtime["outbounds"][0]["tag"], "direct")
        self.assertIn(DOMESTIC, fixture.queries("direct"))
        self.assertIn(OUTSIDE, fixture.queries("proxy"))

    def test_ready_transit_blocks_before_inbounds_then_uses_exit_and_falls_back(self) -> None:
        outbound, exit_tag, port, overrides = self.make_transit_job()
        relay = self.start_exit(port)
        create_inbounds = install.create_inbounds

        def verify_then_create(api, config, image):
            for tag in configured_inbound_tags(config):
                self.assertEqual(self.route(api, tag), "blocked")
            create_inbounds(api, config, image)

        with patch.object(install, "create_inbounds", verify_then_create):
            config = self.install_role("transit", **overrides)
        api = self.api(config)
        tag, = configured_inbound_tags(config)
        self.assertEqual(json.loads((self.directory / ROLE_STATE_FILE).read_text())["transitPhase"], "active")
        self.wait_for_route(api, tag, exit_tag)
        self.assertEqual(self.route(api, tag, ip="77.88.8.8"), "direct")
        original_template = self.database()["xrayTemplateConfig"]
        original_state = (self.directory / ROLE_STATE_FILE).read_bytes()
        configured = json.loads(outbound.read_text())
        configured["settings"]["servers"][0]["port"] = free_port()
        outbound.write_text(json.dumps(configured))
        with patch.object(transit, "PROBE_TIMEOUT", 2.5), self.assertRaises(transit.TransitActivationTimeout):
            reconfigure.apply_config(self.directory, config, config, AUTH, interactive=False)
        self.assertEqual(self.database()["xrayTemplateConfig"], original_template)
        self.assertEqual((self.directory / ROLE_STATE_FILE).read_bytes(), original_state)
        configured["settings"]["servers"][0]["port"] = port
        outbound.write_text(json.dumps(configured))
        api = self.api(config)
        self.wait_for_route(api, tag, exit_tag)
        docker("stop", relay, capture=True)
        self.wait_for_route(api, tag, "blocked")

    def test_transit_client_traffic_stays_blocked_after_ordinary_restart(self) -> None:
        _, exit_tag, port, overrides = self.make_transit_job()
        hostname = "discord.com"
        relay = self.start_exit(port, fixture_hostname=hostname)
        panel_port = free_port()
        render_compose = install.render_compose

        def local_reality_target(config):
            definition = yaml.safe_load(render_compose(config))
            definition["services"]["panel"]["extra_hosts"] = [f"{PANEL}:127.0.0.1"]
            return yaml.safe_dump(definition, sort_keys=False)

        with patch.object(install, "render_compose", local_reality_target):
            config = self.install_role(
                "transit", **overrides, panel_port=panel_port,
                reality_sni=[PANEL], reality_target=f"{PANEL}:{panel_port}",
            )
        api = self.api(config)
        inbound, = api.call(transit.INBOUNDS)
        stream_settings = inbound["streamSettings"]
        if isinstance(stream_settings, str):
            stream_settings = json.loads(stream_settings)
        reality_settings = stream_settings["realitySettings"]
        client_id = str(uuid4())
        api.call("panel/api/clients/add", {
            "client": {"id": client_id, "email": "fixture-transit-client", "enable": True, "subId": "fixture-client"},
            "inboundIds": [inbound["id"]],
        })
        api.call("panel/api/server/restartXrayService", {})
        socks_port = free_port()
        client_config = self.root / "client.json"
        client_config.write_text(json.dumps({
            "inbounds": [{"listen": "127.0.0.1", "port": socks_port, "protocol": "socks"}],
            "outbounds": [{
                "protocol": "vless",
                "settings": {"vnext": [{
                    "address": "127.0.0.1", "port": config["reality_port"], "users": [{"id": client_id, "encryption": "none"}],
                }]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
                    "fingerprint": "chrome", "serverName": PANEL,
                    "password": reality_settings["settings"]["publicKey"], "shortId": reality_settings["shortIds"][0],
                }},
            }],
        }))
        client = f"role-client-{self.root.name}"
        docker(
            "run", "-d", "--name", client, "--network", "host",
            "--mount", f"type=bind,source={client_config},target=/client.json,readonly",
            "--entrypoint", "/bin/sh", "ghcr.io/mhsanaei/3x-ui:latest", "-ec",
            'set -- /app/bin/xray-linux-*; exec "$1" run -config /client.json', capture=True,
        )
        self.addCleanup(docker, "rm", "-f", client, capture=True)
        tag = inbound["tag"]
        target = roles.TRANSIT_PROBE_URL.replace("127.0.0.1", hostname)

        def check_http():
            return subprocess.run([
                "curl", "--silent", "--show-error", "--max-time", "4", "--socks5-hostname",
                f"127.0.0.1:{socks_port}", "--output", "/dev/null", "--write-out", "%{http_code}", target,
            ], check=False, capture_output=True, text=True)

        self.wait_for_route(api, tag, exit_tag)
        for _ in range(20):
            response = check_http()
            if response.stdout == "204":
                break
            time.sleep(0.2)
        self.assertEqual((response.returncode, response.stdout), (0, "204"), response.stderr)
        docker("stop", relay, capture=True)
        compose(self.directory, "restart", "panel")
        lifecycle._panel_health(self.directory, config)
        self.wait_for_route(self.api(config), tag, "blocked")
        response = check_http()
        self.assertNotEqual(response.returncode, 0)
        self.assertEqual(response.stdout, "000")

    def test_transit_reset_blocks_new_inbounds_before_reactivating_the_role(self) -> None:
        _, exit_tag, port, overrides = self.make_transit_job()
        relay = self.start_exit(port)
        config = self.install_role("transit", **overrides, subscription_enabled=False)
        previous_path = self.database()["webBasePath"]
        tag, = configured_inbound_tags(config)
        create_inbounds = lifecycle.create_inbounds
        verified = []

        def verify_then_create(api, reset_config, image):
            self.assertEqual(self.route(api, tag), "blocked")
            verified.append(tag)
            create_inbounds(api, reset_config, image)

        with patch.object(lifecycle, "create_inbounds", verify_then_create):
            lifecycle.reset(self.directory, config, AUTH, interactive=False)
        self.assertEqual(verified, [tag])
        self.assertNotEqual(self.database()["webBasePath"], previous_path)
        self.assertEqual(self.database()["subEnable"], "false")
        state = json.loads((self.directory / ROLE_STATE_FILE).read_text())
        self.assertEqual(state["transitPhase"], "active")
        self.wait_for_route(self.api(config), tag, exit_tag)
        compose(self.directory, "restart", "panel")
        lifecycle._panel_health(self.directory, config)
        self.wait_for_route(self.api(config), tag, exit_tag)

        previous_rows = self.database()
        state_path = self.directory / ROLE_STATE_FILE
        previous_state = state_path.read_bytes()
        docker("stop", relay, capture=True)
        with patch.object(transit, "PROBE_TIMEOUT", 2.5), self.assertRaises(transit.TransitActivationTimeout):
            lifecycle.reset(self.directory, config, AUTH, interactive=False)
        restored = self.database()
        for key in ("webBasePath", "xrayTemplateConfig", "subEnable"):
            self.assertEqual(restored[key], previous_rows[key])
        self.assertEqual(state_path.read_bytes(), previous_state)
        self.wait_for_route(self.api(config), tag, "blocked")

    def test_transit_dns_overlap_uses_proxy_and_never_leaks_to_direct_on_failure(self) -> None:
        preset = json.loads((ASSETS / "presets/transit/dns.json").read_text())
        fixture = RoleDNSFixture(self, self.root, preset)
        blocked_site = "discord.com"
        dns = json.loads(fixture.path.read_text())
        dns["servers"][1]["domains"].append(f"full:{blocked_site}")
        fixture.path.write_text(json.dumps(dns))
        _, _, port, overrides = self.make_transit_job()
        self.start_exit(port)
        config = self.install_role("transit", dns_file=str(fixture.path), **overrides)
        api = self.api(config)
        current = json.loads(api.call(XRAY_READ, {}))
        template = current["xraySetting"]
        dns_port = free_port()
        template["inbounds"].append({
            "tag": "test-dns-queries", "protocol": "tunnel", "listen": "127.0.0.1", "port": dns_port,
            "settings": {"rewriteAddress": "1.1.1.1", "rewritePort": 53, "network": "tcp"},
        })
        template["outbounds"].append({"tag": "test-built-in-dns", "protocol": "dns"})
        template["routing"]["rules"].insert(-1, {
            "type": "field", "inboundTag": ["test-dns-queries"], "outboundTag": "test-built-in-dns",
        })
        api.call(XRAY_UPDATE, {
            "xraySetting": json.dumps(template), "outboundTestUrl": current["outboundTestUrl"],
        }, form=True)
        self.wait_for_route(api, configured_inbound_tags(config)[0], "test-exit")
        self.assertEqual(query_a(dns_port, OVERLAP), PROXY_ANSWER)
        self.assertEqual(query_a(dns_port, DOMESTIC), DIRECT_ANSWER)
        self.assertEqual(query_a(dns_port, OUTSIDE), PROXY_ANSWER)
        self.assertEqual(fixture.queries("proxy"), [OVERLAP, OUTSIDE])
        self.assertEqual(fixture.queries("direct"), [DOMESTIC])
        tag = configured_inbound_tags(config)[0]
        for domain, expected in ((DOMESTIC, "direct"), (blocked_site, "test-exit")):
            with self.subTest(domain=domain):
                status = api.call(transit.ROUTE_TEST, {"inboundTag": tag, "domain": domain, "port": 443}, form=True)
                self.assertEqual(status["outboundTag"], expected)
        self.assertIn(blocked_site, fixture.queries("direct"))
        fixture.stop_proxy_answers()
        self.assertIsNone(query_a(dns_port, OVERLAP))
        self.assertGreater(fixture.queries("proxy").count(OVERLAP), 1)
        self.assertNotIn(OVERLAP, fixture.queries("direct"))

    def test_pending_transit_and_retry_after_first_activation_timeout(self) -> None:
        outbound, exit_tag, port, overrides = self.make_transit_job(pending=True)
        config = self.install_role("transit", **overrides)
        api = self.api(config)
        tag, = configured_inbound_tags(config)
        state = self.directory / ROLE_STATE_FILE
        self.assertEqual(json.loads(state.read_text())["transitPhase"], "blocked")
        self.assertEqual(self.route(api, tag), "blocked")
        gui_tag = "gui-client"
        api.call("panel/api/inbounds/add", {
            "remark": "GUI inbound", "tag": gui_tag, "enable": True, "listen": "127.0.0.1", "port": free_port(),
            "protocol": "vless", "settings": {"decryption": "none", "clients": []},
            "streamSettings": {"network": "tcp", "security": "none"},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
        })
        before = api.call(transit.INBOUNDS)
        self.assertIn(gui_tag, [inbound["tag"] for inbound in before])
        ready = config | {"transit": {"outbound_files": [str(outbound)], "allow_pending_exits": True}}
        with (
            patch.object(transit, "PROBE_TIMEOUT", 2.5),
            self.assertRaises(transit.TransitActivationTimeout),
        ):
            reconfigure.apply_config(self.directory, config, ready, AUTH, interactive=False)
        api = self.api(config)
        self.assertEqual(self.route(api, tag), "blocked")
        self.assertEqual(self.route(api, gui_tag), "blocked")
        self.assertEqual(api.call(transit.INBOUNDS), before)
        self.start_exit(port)
        reconfigure.apply_config(self.directory, config, ready, AUTH, interactive=False)
        api = self.api(config)
        self.wait_for_route(api, tag, exit_tag)
        self.wait_for_route(api, gui_tag, exit_tag)
        final = json.loads(self.database()["xrayTemplateConfig"])["routing"]["rules"][-1]
        self.assertEqual(final["inboundTag"], [tag, gui_tag])
        self.assertEqual(final["balancerTag"], "proxy")
        self.assertEqual(api.call(transit.INBOUNDS), before)

    def test_failed_clean_transit_keeps_blocked_installation_and_same_yaml_can_retry(self) -> None:
        _, exit_tag, port, overrides = self.make_transit_job()
        with (
            patch.object(transit, "PROBE_TIMEOUT", 2.5),
            self.assertRaises(transit.TransitActivationTimeout),
        ):
            self.install_role("transit", **overrides)
        config = self.saved_config()
        state = self.directory / ROLE_STATE_FILE
        self.assertEqual(json.loads(state.read_text())["transitPhase"], "blocked")
        api = self.api(config)
        tag, = configured_inbound_tags(config)
        self.assertEqual(self.route(api, tag), "blocked")
        self.assertEqual(len(api.call(transit.INBOUNDS)), 1)
        self.start_exit(port)
        reconfigure.apply_config(self.directory, config, config, AUTH, interactive=False)
        self.wait_for_route(api, tag, exit_tag)
