"""Apply roles against an isolated 3x-ui and exercise its running services."""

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
from http.client import HTTPSConnection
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
from setup3ui.deploy.compose import PANEL_IMAGE
from setup3ui.deploy.managed import ROLE_STATE_FILE, backup_installation, compose
from setup3ui.deploy.role_apply import SETTING_READ, SETTING_UPDATE, XRAY_READ, XRAY_UPDATE
from setup3ui.host.docker import docker
from setup3ui.panel.api import PanelAPI, _LoopbackHTTPS
from setup3ui.panel.inbounds import configured_inbound_tags
from setup3ui.panel.nodes import NODES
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
        self.enterContext(patch("setup3ui.panel.inbounds.country_flag", return_value="🇩🇰"))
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

    def xui_file(self, **values) -> str:
        path = self.root / "xui-settings.yml"
        path.write_text(yaml.safe_dump(values), encoding="utf-8")
        return str(path)

    def install_role(self, role: str, **overrides) -> dict:
        panel_port, sub_port = free_port(), free_port()
        while panel_port == sub_port:
            sub_port = free_port()
        config = validate_config({
            "role": role, "domain": "example.org", "email": "ops@example.org", "https": "certbot",
            "install_dir": str(self.directory), "panel_port": panel_port, "subscription_port": sub_port,
            "reality": False, "direct_xhttp": False, "nftguard": {"enabled": False},
        } | ({"warp": False} if role == "exit" else {}) | AUTH | overrides)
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
            "--entrypoint", "/bin/sh", PANEL_IMAGE, "-ec",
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
        rules = {
            "Name": "fixture", "DirectSites": ["domain:local.example.org"],
            "ProxySites": [], "BlockSites": [], "RouteOrder": "block-proxy-direct", "DomainStrategy": "IPIfNonMatch",
        }
        config = self.install_role("panel", xui_settings_file=self.xui_file(subJsonRoutingRules=rules))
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

        def fetch_profile(user_agent: str | None = None) -> str:
            with closing(_LoopbackHTTPS(SUB, config["subscription_port"])) as connection:
                if user_agent:
                    connection.request("GET", rows["subPath"] + subscriber, headers={"User-Agent": user_agent})
                else:
                    connection.request("GET", path)
                with connection.getresponse() as profile:
                    self.assertEqual(profile.status, 200)
                    payload = json.loads(profile.read())
                    if user_agent:
                        self.assertIsInstance(payload, list)
                    return json.dumps(payload)

        body = fetch_profile()
        self.assertIn("domain:local.example.org", body)
        for user_agent in ("INCY/1.0", "Happ/1.0", "v2rayN/7.25.6"):
            with self.subTest(user_agent=user_agent):
                self.assertIn("domain:local.example.org", fetch_profile(user_agent))
        rules["DirectSites"] = ["domain:changed.example.org"]
        self.xui_file(subJsonRoutingRules=rules)
        reconfigure.apply_config(self.directory, config, config, AUTH, interactive=False)
        body = fetch_profile()
        self.assertIn("domain:changed.example.org", body)
        self.assertNotIn("domain:local.example.org", body)
        rows = self.database()
        self.assertEqual(rows["subTitle"], "Fixture profile title")
        self.assertEqual(rows["smtpPassword"], "fixture-smtp-secret")
        self.assertNotIn("fixture-smtp-secret", (self.directory / ROLE_STATE_FILE).read_text())
        self.assertTrue(rows["subJsonURI"].startswith(f"https://{SUB}:{config['subscription_port']}/"))
        disabled = config | {"xui_settings_file": self.xui_file(subEnable=False)}
        reconfigure.apply_config(self.directory, config, disabled, AUTH, interactive=False)
        self.assertEqual(self.database()["subEnable"], "false")
        lifecycle._panel_health(self.directory, disabled)

    def test_role_free_install_reapply_and_reset_with_relative_settings_file(self) -> None:
        panel_port, sub_port = free_port(), free_port()
        while panel_port == sub_port:
            sub_port = free_port()
        self.xui_file(subEnable=False, subTitle="Initial role-free title")
        job = self.root / "role-free.yml"
        job.write_text(yaml.safe_dump({
            "domain": "example.org", "email": "ops@example.org", "install_dir": str(self.directory),
            "panel_port": panel_port, "subscription_port": sub_port, "nftguard": {"enabled": False},
            "xui_settings_file": "xui-settings.yml",
        } | AUTH), encoding="utf-8")
        cli.main(["install", "--config", str(job)])
        current = self.saved_config()
        self.assertEqual(current["xui_settings_file"], str(self.root / "xui-settings.yml"))
        self.assertEqual(self.database()["subEnable"], "false")
        self.assertEqual(self.database()["subTitle"], "Initial role-free title")
        path = self.database()["webBasePath"]
        self.xui_file(subEnable=True, subTitle="Updated role-free title")
        cli.main(["install", "--config", str(job)])
        self.assertEqual(self.database()["subEnable"], "true")
        self.assertEqual(self.database()["subTitle"], "Updated role-free title")
        self.assertEqual(self.database()["webBasePath"], path)
        self.xui_file(subEnable=False, subTitle="Reset role-free title")
        cli.main(["reset", "--install-dir", str(self.directory), "--config", str(job), "--yes"])
        self.assertEqual(self.database()["subEnable"], "false")
        self.assertEqual(self.database()["subTitle"], "Reset role-free title")
        self.assertNotEqual(self.database()["webBasePath"], path)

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
                config = self.install_role(
                    role,
                    **(
                        overrides
                        | {
                            "direct_xhttp": True,
                            "direct_xhttp_enabled": True,
                            "reality_exclude_from_sub": False,
                            "direct_xhttp_exclude_from_sub": False,
                            "direct_xhttp_port": free_port(),
                        }
                    ),
                    direct_xhttp_address=hostname, panel_domain=hostname, xui_settings_file=self.xui_file(subEnable=False),
                )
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
                "run", "-d", "--name", name, "--network", network, "--network-alias", hostname,
                "--mount", f"type=bind,source={self.directory / 'db'},target=/etc/x-ui",
                "--mount", f"type=bind,source={self.directory / 'certs'},target=/certs,readonly",
                "-e", "XUI_ENABLE_FAIL2BAN=false", "-e", f"SSL_CERT_FILE=/certs/live/{hostname}/fullchain.pem", PANEL_IMAGE, capture=True,
            )
            self.addCleanup(docker, "rm", "-f", name, capture=True)
            address = docker(
                "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                name, capture=True,
            ).stdout.strip()
            nodes.append((role, config, token, base_path, address))

        addresses = {config["panel_domain"]: address for _, config, _, _, address in nodes}
        resolve = socket.getaddrinfo

        def fixture_dns(host, *args, **kwargs):
            return resolve(addresses.get(host, host), *args, **kwargs)

        self.enterContext(patch.object(socket, "getaddrinfo", side_effect=fixture_dns))
        _, ru, _, ru_path, _ = nodes[0]
        _, en, en_token, en_path, _ = nodes[1]
        ru_api = PanelAPI(ru["panel_domain"], ru["panel_port"], ru_path)
        ru_api.connection = HTTPSConnection(ru["panel_domain"], ru["panel_port"], timeout=8)
        ru_api.login(AUTH["admin_username"], AUTH["admin_password"])
        cert_der = ssl.PEM_cert_to_DER_cert(self.chain.read_text())
        pin = base64.b64encode(hashlib.sha256(cert_der).digest()).decode()
        child_options = {
            "name": "nested-exit", "scheme": "https", "address": en["panel_domain"], "port": en["panel_port"],
            "basePath": en_path, "apiToken": en_token, "enable": True, "allowPrivateAddress": True,
            "tlsVerifyMode": "pin", "pinnedCertSha256": pin,
        }
        deadline = time.monotonic() + 20
        while True:
            probe = ru_api.call(f"{NODES}/test", child_options, sensitive=True)
            if probe["status"] == "online":
                break
            self.assertLess(time.monotonic(), deadline, probe["error"])
            time.sleep(0.5)
        child = ru_api.call(f"{NODES}/add", child_options, sensitive=True)
        deadline = time.monotonic() + 40
        while not any(row.get("nodeId") == child["id"] for row in ru_api.call(transit.INBOUNDS, sensitive=True)):
            self.assertLess(time.monotonic(), deadline, "RU did not import its child inbound.")
            time.sleep(0.5)

        panel_nodes = []
        for role, node_config, token, base_path, _ in nodes:
            token_file = self.root / f"{role}.token"
            token_file.write_text(token)
            token_file.chmod(0o600)
            panel_nodes.append({
                "name": role, "url": f"https://{node_config['panel_domain']}:{node_config['panel_port']}{base_path}",
                "token_file": str(token_file), "inbounds": "all", "allow_private_address": True,
            })
        self.directory = central_dir
        self.certs = central_dir / "certs" / "live" / PANEL
        render_compose = install.render_compose

        def include_fixture_dns(config):
            definition = yaml.safe_load(render_compose(config))
            panel = definition["services"]["panel"]
            panel["extra_hosts"] = [f"{host}:{address}" for host, address in addresses.items()]
            panel["volumes"].append(f"{self.chain}:/fixture-ca.pem:ro")
            panel["environment"]["SSL_CERT_FILE"] = "/fixture-ca.pem"
            return yaml.safe_dump(definition, sort_keys=False)

        with patch.object(install, "render_compose", include_fixture_dns):
            config = self.install_role("panel", panel_nodes=panel_nodes)
            reconfigure.apply_config(self.directory, config, config, AUTH, interactive=False)
        api = self.api(config)
        credentials = self.root / "node-auth.yml"
        credentials.write_text(yaml.safe_dump(AUTH))
        first = panel_nodes[0]
        cli.main([
            "node", "add", "--name", first["name"], "--url", first["url"], "--token-file", first["token_file"],
            "--inbound", "all", "--allow-private-address", "--config", str(credentials),
            "--install-dir", str(self.directory),
        ])
        registered = {row["name"]: row for row in api.call(f"{NODES}/list") if not row.get("transitive")}
        self.assertEqual(set(registered), {"transit", "exit"})
        subscriber = "fixture-central-subscription"
        client_id = str(uuid4())
        client_inbounds = []
        node_ids = {}
        for role, node_config, _, _, address in nodes:
            node = registered[role]
            node_ids[role] = node["id"]
            self.assertEqual(node["inboundSyncMode"], "selected")
            self.assertEqual(set(node["inboundTags"]), set(configured_inbound_tags(node_config)))
            owned = [row for row in api.call(transit.INBOUNDS, sensitive=True) if row.get("nodeId") == node["id"]]
            self.assertEqual(len(owned), len(node["inboundTags"]))
            self.assertTrue(all(row["originNodeGuid"] == node["guid"] for row in owned))
            client_inbounds.append(next(row["id"] for row in owned if row["port"] == node_config["direct_xhttp_port"]))
            with self.assertRaises(ConnectionRefusedError):
                socket.create_connection((address, node_config["subscription_port"]), timeout=2).close()
        for role, node_config, *_ in nodes:
            deadline = time.monotonic() + 40
            while True:
                adopted = [
                    entry for entry in api.call("panel/api/inbounds/list")
                    if entry["nodeId"] == node_ids[role] and entry["port"] == node_config["direct_xhttp_port"]
                ]
                if adopted or time.monotonic() >= deadline:
                    break
                time.sleep(0.5)
            entry, = adopted
            host, = api.call(f"panel/api/hosts/byInbound/{entry['id']}")
            self.assertEqual(host["remark"], role)
            self.assertEqual(json.loads(host["muxParams"]), {"enabled": False})
        api.call("panel/api/clients/add", {
            "client": {"id": client_id, "email": "fixture-central", "subId": subscriber, "enable": True},
            "inboundIds": client_inbounds,
        }, sensitive=True)
        path = (self.database().get("subJsonPath") or "/json/") + subscriber + "?view=raw"
        with closing(_LoopbackHTTPS(SUB, config["subscription_port"])) as connection:
            connection.request("GET", path)
            with connection.getresponse() as profile:
                self.assertEqual(profile.status, 200)
                body = json.dumps(json.loads(profile.read()))
        self.assertEqual(body.count(client_id), 2)

    def test_transit_install_from_preserves_template_and_two_factor_offline(self) -> None:
        _, _, _, overrides = self.make_transit_job(pending=True)
        source_config = self.install_role("transit", **overrides, xui_settings_file=self.xui_file(subEnable=False))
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
            "xui_settings_file": self.xui_file(subEnable=True),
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
        config = self.install_role("exit", xui_settings_file=self.xui_file(subEnable=False))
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
        self.assertEqual(
            result["xraySetting"]["outbounds"][0]["streamSettings"]["sockopt"]["domainStrategy"],
            "ForceIPv4v6",
        )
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
        config = self.install_role("exit", xui_settings_file=self.xui_file(subEnable=False), routing_file=str(routing))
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
        saved_update: dict[str, str] = {}

        def persisted_without_relaunch(self_api, endpoint, body=None, **flags):
            # Both stored files are current, but the old process still serves the API.
            if endpoint == role_apply.XRAY_UPDATE:
                with closing(sqlite3.connect(self.directory / "db" / "x-ui.db", timeout=5)) as db, db:
                    for key, value in (
                        ("xrayTemplateConfig", body["xraySetting"]), ("xrayOutboundTestUrl", body["outboundTestUrl"]),
                    ):
                        db.execute("UPDATE settings SET value = ? WHERE key = ?", (value, key))
                saved_update["xraySetting"] = body["xraySetting"]
                saved_update["outboundTestUrl"] = body["outboundTestUrl"]
                runtime["routing"] = json.loads(body["xraySetting"])["routing"]
                compose(
                    self.directory, "exec", "-T", "panel", "/bin/sh", "-ec", "cat > /app/bin/config.json",
                    input_text=json.dumps(runtime), capture=True,
                )
                requests.append(endpoint)
                return None
            if endpoint == role_apply.XRAY_READ and saved_update:
                response = original_call(self_api, endpoint, body, **flags)
                if self.database().get("xrayTemplateConfig") == saved_update["xraySetting"]:
                    data = json.loads(response) if isinstance(response, str) else dict(response)
                    data["xraySetting"] = json.loads(saved_update["xraySetting"])
                    data["outboundTestUrl"] = saved_update["outboundTestUrl"]
                    return json.dumps(data) if isinstance(response, str) else data
                return response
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
        inbound, = api.call(transit.INBOUNDS)
        desired = config | {"reality_tag": "renamed-transit-tcp"}
        reconfigure.apply_config(self.directory, config, desired, AUTH, interactive=False)
        config = self.saved_config()
        api = self.api(config)
        renamed, = api.call(transit.INBOUNDS)
        self.assertEqual(renamed["id"], inbound["id"])
        self.assertEqual(renamed["tag"], "renamed-transit-tcp")
        tag = renamed["tag"]
        self.wait_for_route(api, tag, exit_tag)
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

    def test_exit_provisions_and_exports_one_client_and_cli_adds_another(self) -> None:
        config = self.install_role(
            "exit", reality=True, direct_xhttp=True, direct_xhttp_enabled=True,
            reality_port=free_port(), direct_xhttp_port=free_port(),
        )
        self.assertTrue(config["exit_client"]["name"].startswith("transit-"))
        path = self.directory / "outbounds" / config["exit_client"]["export_outbound"]
        api = self.api(config)
        inbound_ids = sorted(item["id"] for item in api.call(transit.INBOUNDS))
        service, = api.call("panel/api/clients/list")
        self.assertEqual(service["email"], config["exit_client"]["name"])
        self.assertEqual(sorted(service["inboundIds"]), inbound_ids)
        outbound = json.loads(path.read_bytes())
        server = outbound["settings"]
        self.assertEqual(server["id"], service["uuid"])
        self.assertEqual(server["port"], config["reality_port"])
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        original = path.read_bytes()
        path.unlink()
        reconfigure.apply_config(self.directory, config, config, AUTH, interactive=False)
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(len(api.call("panel/api/clients/list")), 1)

        credentials = self.root / "credentials.yml"
        credentials.write_text(yaml.safe_dump(AUTH))
        cli_export = self.root / "xhttp.json"
        result = subprocess.run([
            str(ASSETS.parents[1] / "setup-3x-ui"),
            "client", "add", "--install-dir", str(self.directory), "--config", str(credentials),
            "--name", "fixture-cli", "--inbound", config["direct_xhttp_tag"],
            "--export-outbound", str(cli_export),
        ], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(AUTH["admin_password"], result.stdout + result.stderr)
        clients = {client["email"]: client for client in api.call("panel/api/clients/list")}
        self.assertEqual(len(clients["fixture-cli"]["inboundIds"]), 1)
        exported = json.loads(cli_export.read_bytes())
        self.assertEqual(exported["streamSettings"]["network"], "xhttp")
        endpoint = exported["settings"]
        self.assertEqual(endpoint["port"], config["direct_xhttp_port"])
        self.assertEqual(endpoint["id"], clients["fixture-cli"]["uuid"])

        lifecycle.reset(self.directory, config, AUTH, interactive=False)
        rebuilt, = self.api(config).call("panel/api/clients/list")
        self.assertNotEqual(rebuilt["uuid"], service["uuid"])
        outbound = json.loads(path.read_bytes())
        self.assertEqual(outbound["settings"]["id"], rebuilt["uuid"])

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
                "settings": {
                    "address": "127.0.0.1", "port": config["reality_port"], "id": client_id, "encryption": "none",
                },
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
            "--entrypoint", "/bin/sh", PANEL_IMAGE, "-ec",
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
        config = self.install_role("transit", **overrides, xui_settings_file=self.xui_file(subEnable=False))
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

    def test_node_replace_and_remove_preserve_client_and_subscription(self) -> None:
        network = f"node-replace-{os.getpid()}"
        docker("network", "create", network, capture=True)
        self.addCleanup(docker, "network", "rm", network, capture=True)
        central_dir = self.directory
        hostname = "exit.example.org"

        shared_tcp_port = free_port()
        shared_xhttp_port = free_port()
        while shared_xhttp_port == shared_tcp_port:
            shared_xhttp_port = free_port()

        def prepare_node_state(stage_name: str) -> tuple[Path, dict, str, str]:
            node_dir = self.root / stage_name
            self.directory = node_dir
            self.certs = node_dir / "certs" / "live" / hostname
            try:
                node_cfg = self.install_role(
                    "exit", reality=True, direct_xhttp=True, direct_xhttp_enabled=True,
                    reality_exclude_from_sub=False, direct_xhttp_exclude_from_sub=False,
                    reality_port=shared_tcp_port,
                    reality_address=hostname, direct_xhttp_address=hostname,
                    direct_xhttp_port=shared_xhttp_port, panel_domain=hostname,
                    xui_settings_file=self.xui_file(subEnable=False),
                )
                token_out = StringIO()
                with redirect_stdout(token_out):
                    lifecycle.rotate_token(node_dir, node_cfg, "central-fixture")
                token = token_out.getvalue().split("Node API token: ", 1)[1].strip()
                base_path = self.database()["webBasePath"]
            finally:
                self.clean_installation()
            return node_dir, node_cfg, token, base_path

        def start_node_container(node_dir: Path, cname: str) -> str:
            docker(
                "run", "-d", "--name", cname, "--network", network, "--network-alias", hostname,
                "--mount", f"type=bind,source={node_dir / 'db'},target=/etc/x-ui",
                "--mount", f"type=bind,source={node_dir / 'certs'},target=/certs,readonly",
                "-e", "XUI_ENABLE_FAIL2BAN=false", f"-e", f"SSL_CERT_FILE=/certs/live/{hostname}/fullchain.pem",
                PANEL_IMAGE, capture=True,
            )
            self.addCleanup(docker, "rm", "-f", cname, capture=True)
            return docker(
                "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                cname, capture=True,
            ).stdout.strip()

        dir1, node_cfg1, token1, path1 = prepare_node_state("node-v1")
        dir2, node_cfg2, token2, path2 = prepare_node_state("node-v2")
        addr1 = start_node_container(dir1, f"{network}-v1")
        addresses = {hostname: addr1}
        resolve = socket.getaddrinfo

        def fixture_dns(host, *args, **kwargs):
            return resolve(addresses.get(host, host), *args, **kwargs)

        self.enterContext(patch.object(socket, "getaddrinfo", side_effect=fixture_dns))
        token_file1 = self.root / "exit1.token"
        token_file1.write_text(token1)
        token_file1.chmod(0o600)
        panel_nodes = [{
            "name": "exit", "url": f"https://{hostname}:{node_cfg1['panel_port']}{path1}",
            "token_file": str(token_file1), "inbounds": "all", "allow_private_address": True,
        }]
        sub_hosts = [{
            "node": "exit", "address": hostname, "tcp_port": 443,
            "tcp_inbound_port": node_cfg1["reality_port"], "xhttp_port": node_cfg1["direct_xhttp_port"],
        }]
        self.directory = central_dir
        self.certs = central_dir / "certs" / "live" / PANEL
        render_compose = install.render_compose

        def include_fixture_dns(cfg):
            definition = yaml.safe_load(render_compose(cfg))
            panel = definition["services"]["panel"]
            panel["extra_hosts"] = [f"{h}:{a}" for h, a in addresses.items()]
            panel["volumes"].append(f"{self.chain}:/fixture-ca.pem:ro")
            panel["environment"]["SSL_CERT_FILE"] = "/fixture-ca.pem"
            return yaml.safe_dump(definition, sort_keys=False)

        with patch.object(install, "render_compose", include_fixture_dns):
            config = self.install_role("panel", panel_nodes=panel_nodes, subscription_hosts=sub_hosts)
        api = self.api(config)
        old_node = next(r for r in api.call(f"{NODES}/list") if not r.get("transitive") and r["name"] == "exit")
        old_guid = old_node["guid"]
        old_inbounds = [r["id"] for r in api.call(transit.INBOUNDS, sensitive=True) if r.get("nodeId") == old_node["id"]]
        self.assertEqual(len(old_inbounds), 2)

        subscriber = "fixture-replace-sub"
        client_id = str(uuid4())
        api.call("panel/api/clients/add", {
            "client": {"id": client_id, "email": "fixture-replace", "subId": subscriber, "enable": True},
            "inboundIds": old_inbounds,
        }, sensitive=True)

        # Reinstall the node from scratch (new panelGuid, new basePath, new token).
        docker("rm", "-f", f"{network}-v1", capture=True)
        addr2 = start_node_container(dir2, f"{network}-v2")
        addresses[hostname] = addr2
        self.directory = central_dir
        self.certs = central_dir / "certs" / "live" / PANEL

        # Update panel container /etc/hosts in-place to point hostname to the rebuilt node container.
        compose(
            self.directory, "exec", "-T", "panel", "/bin/sh", "-ec",
            f"grep -v '{hostname}' /etc/hosts > /tmp/hosts && echo '{addr2} {hostname}' >> /tmp/hosts && cat /tmp/hosts > /etc/hosts && rm /tmp/hosts",
        )
        token_file2 = self.root / "exit2.token"
        token_file2.write_text(token2)
        token_file2.chmod(0o600)
        credentials = self.root / "node-auth.yml"
        credentials.write_text(yaml.safe_dump(AUTH))

        cli.main([
            "node", "replace", "--name", "exit",
            "--url", f"https://{hostname}:{node_cfg2['panel_port']}{path2}",
            "--token-file", str(token_file2), "--inbound", "all", "--allow-private-address",
            "--yes", "--config", str(credentials), "--install-dir", str(self.directory),
        ])
        new_node = next(r for r in api.call(f"{NODES}/list") if not r.get("transitive") and r["name"] == "exit")
        self.assertNotEqual(new_node["guid"], old_guid)
        new_inbounds = [r for r in api.call(transit.INBOUNDS, sensitive=True) if r.get("nodeId") == new_node["id"]]
        self.assertEqual(len(new_inbounds), 2)
        self.assertFalse(any(r.get("nodeId") == old_node["id"] for r in api.call(transit.INBOUNDS, sensitive=True)))
        xhttp_row = next(r for r in new_inbounds if r["port"] == node_cfg2["direct_xhttp_port"])
        host_entry, = api.call(f"panel/api/hosts/byInbound/{xhttp_row['id']}")
        self.assertEqual(host_entry["remark"], "exit")
        client_row = next(r for r in api.call("panel/api/clients/list", sensitive=True) if r["email"] == "fixture-replace")
        self.assertEqual(client_row["uuid"], client_id)
        self.assertEqual(client_row["subId"], subscriber)

        path = (self.database().get("subJsonPath") or "/json/") + subscriber + "?view=raw"
        with closing(_LoopbackHTTPS(SUB, config["subscription_port"])) as connection:
            connection.request("GET", path)
            with connection.getresponse() as profile:
                self.assertEqual(profile.status, 200)
                body = json.dumps(json.loads(profile.read()))
        self.assertEqual(body.count(client_id), 2)
        self.assertEqual(self.saved_config()["panel_nodes"][0]["token_file"], str(token_file2))

        cli.main([
            "node", "remove", "--name", "exit", "--yes",
            "--config", str(credentials), "--install-dir", str(self.directory),
        ])
        self.assertFalse(any(not r.get("transitive") and r["name"] == "exit" for r in api.call(f"{NODES}/list")))
        self.assertFalse(any(r.get("nodeId") == new_node["id"] for r in api.call(transit.INBOUNDS, sensitive=True)))
        self.assertEqual(self.saved_config()["panel_nodes"], [])

    def test_transit_exit_add_and_remove_against_real_exit_panel(self) -> None:
        from setup3ui.deploy import managed as managed_mod

        network = f"exit-sync-{uuid4().hex[:8]}"
        docker("network", "create", network, capture=True)
        self.addCleanup(docker, "network", "rm", network, capture=True)

        exit_dir = self.root / "exit"
        transit_dir = self.root / "transit"
        exit_host = "exit.example.org"

        self.enterContext(patch.object(install, "check_external_target_loop"))
        self.enterContext(patch.object(reconfigure, "check_external_target_loop"))

        # 1. Provision real exit panel and run its container on the isolated network.
        self.directory = exit_dir
        self.certs = exit_dir / "certs" / "live" / exit_host
        try:
            exit_cfg = self.install_role(
                "exit",
                reality=True,
                reality_port=free_port(),
                reality_sni=["www.example.org"],
                reality_target="www.example.org:443",
                direct_xhttp=False,
                panel_domain=exit_host,
                reality_address=exit_host,
            )
            lifecycle._panel_health(self.directory, exit_cfg)
            tok_out = StringIO()
            with redirect_stdout(tok_out):
                lifecycle.rotate_token(self.directory, exit_cfg, "setup-3x-ui")
            exit_token = tok_out.getvalue().split("Node API token: ", 1)[1].strip()
            exit_path = self.database()["webBasePath"]
        finally:
            self.clean_installation()

        exit_cname = f"{network}-exit"
        docker(
            "run", "-d", "--name", exit_cname, "--network", network, "--network-alias", exit_host,
            "--mount", f"type=bind,source={exit_dir / 'db'},target=/etc/x-ui",
            "--mount", f"type=bind,source={exit_dir / 'certs'},target=/certs,readonly",
            "-e", "XUI_ENABLE_FAIL2BAN=false", "-e", f"SSL_CERT_FILE=/certs/live/{exit_host}/fullchain.pem",
            PANEL_IMAGE, capture=True,
        )
        self.addCleanup(docker, "rm", "-f", exit_cname, capture=True)
        exit_ip = docker(
            "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            exit_cname, capture=True,
        ).stdout.strip()

        # 2. Provision real transit installation (pending exits, certbot) and connect to exit via exit add.
        self.directory = transit_dir
        self.certs = transit_dir / "certs" / "live" / PANEL
        self.install_role(
            "transit",
            reality=True,
            reality_port=free_port(),
            reality_sni=["www.example.org"],
            reality_target="www.example.org:443",
            direct_xhttp=False,
            transit={"allow_pending_exits": True},
        )
        _, probe_url, _, _ = self.make_transit_job(pending=True)
        token_file = self.root / "exit.token"
        token_file.write_text(f"{exit_token}\n", encoding="utf-8")
        token_file.chmod(0o600)

        resolve = socket.getaddrinfo
        self.enterContext(patch.object(socket, "getaddrinfo", side_effect=lambda h, *a, **kw: resolve(exit_ip if h == exit_host else h, *a, **kw)))

        with (
            patch.object(managed_mod, "operation_lock", lambda: patch.object(os, "geteuid", return_value=0)),
            patch.object(managed_mod, "managed_directory", return_value=transit_dir),
            patch.object(reconfigure, "check_dns"),
            patch.object(reconfigure, "tcp_listeners", return_value=[]),
            patch.object(roles, "TRANSIT_PROBE_URL", probe_url),
            patch("setup3ui.deploy.transit._wait_for_exit", return_value=True),
        ):
            cli.main([
                "exit", "add",
                "--url", f"https://{exit_host}:{exit_cfg['panel_port']}{exit_path}",
                "--token-file", str(token_file),
                "--allow-private-address",
                "--install-dir", str(transit_dir),
                "--non-interactive",
            ])

        saved_after_add = self.saved_config()
        self.assertFalse(saved_after_add["transit"]["allow_pending_exits"])
        self.assertEqual(len(saved_after_add["transit"]["outbound_files"]), 1)
        ob_file = Path(saved_after_add["transit"]["outbound_files"][0])
        self.assertTrue(ob_file.is_file())
        self.assertEqual(ob_file.stat().st_mode & 0o777, 0o600)

        # Remove via positional slug without password (F-009 + I-004).
        from setup3ui.panel.exit_sync import list_transit_exits

        added_slug = list_transit_exits(saved_after_add)[0]["slug"]
        with (
            patch.object(managed_mod, "operation_lock", lambda: patch.object(os, "geteuid", return_value=0)),
            patch.object(managed_mod, "managed_directory", return_value=transit_dir),
            patch.object(reconfigure, "check_dns"),
            patch.object(reconfigure, "tcp_listeners", return_value=[]),
        ):
            cli.main([
                "exit", "remove", "--name", added_slug, "--yes",
                "--install-dir", str(transit_dir),
                "--non-interactive",
            ])
        saved_after_rm = self.saved_config()
        self.assertTrue(saved_after_rm["transit"]["allow_pending_exits"])
        self.assertEqual(saved_after_rm["transit"]["outbound_files"], [])
        self.assertFalse(ob_file.exists())

    def test_panel_auto_hosts_and_node_sync_with_2fa(self) -> None:
        from setup3ui.deploy import managed as managed_mod

        network = f"auto-hosts-{uuid4().hex[:8]}"
        docker("network", "create", network, capture=True)
        self.addCleanup(docker, "network", "rm", network, capture=True)

        exit_dir = self.root / "exit"
        central_dir = self.root / "central"
        exit_host = "exit.example.org"

        self.enterContext(patch.object(install, "check_external_target_loop"))
        self.enterContext(patch.object(reconfigure, "check_external_target_loop"))

        self.directory = exit_dir
        self.certs = exit_dir / "certs" / "live" / exit_host
        try:
            exit_cfg = self.install_role(
                "exit",
                reality=True,
                reality_port=free_port(),
                reality_sni=["www.example.org"],
                reality_target="www.example.org:443",
                direct_xhttp=True,
                direct_xhttp_enabled=True,
                direct_xhttp_port=free_port(),
                panel_domain=exit_host,
                direct_xhttp_address=exit_host,
                xui_settings_file=self.xui_file(subEnable=False),
            )
            lifecycle._panel_health(self.directory, exit_cfg)
            tok_out = StringIO()
            with redirect_stdout(tok_out):
                lifecycle.rotate_token(self.directory, exit_cfg, "setup-3x-ui")
            exit_token = tok_out.getvalue().split("Node API token: ", 1)[1].strip()
            exit_path = self.database()["webBasePath"]
        finally:
            self.clean_installation()

        exit_cname = f"{network}-exit"
        docker(
            "run", "-d", "--name", exit_cname, "--network", network, "--network-alias", exit_host,
            "--mount", f"type=bind,source={exit_dir / 'db'},target=/etc/x-ui",
            "--mount", f"type=bind,source={exit_dir / 'certs'},target=/certs,readonly",
            "-e", "XUI_ENABLE_FAIL2BAN=false", "-e", f"SSL_CERT_FILE=/certs/live/{exit_host}/fullchain.pem",
            PANEL_IMAGE, capture=True,
        )
        self.addCleanup(docker, "rm", "-f", exit_cname, capture=True)
        exit_ip = docker(
            "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            exit_cname, capture=True,
        ).stdout.strip()

        self.directory = central_dir
        self.certs = central_dir / "certs" / "live" / PANEL
        render_compose = install.render_compose

        def include_fixture_dns(config):
            definition = yaml.safe_load(render_compose(config))
            panel = definition["services"]["panel"]
            panel["extra_hosts"] = [f"{exit_host}:{exit_ip}"]
            panel["volumes"].append(f"{self.chain}:/fixture-ca.pem:ro")
            panel["environment"]["SSL_CERT_FILE"] = "/fixture-ca.pem"
            return yaml.safe_dump(definition, sort_keys=False)

        with patch.object(install, "render_compose", include_fixture_dns):
            central_cfg = self.install_role("panel")
        api = self.api(central_cfg)

        # Enable real 2FA on central panel to verify F-009 works without password or 2FA prompt.
        all_settings = api.call(SETTING_READ, {}, sensitive=True)
        all_settings["twoFactorEnable"] = True
        all_settings["twoFactorToken"] = "JBSWY3DPEHPK3PXP"
        api.call(SETTING_UPDATE, all_settings, sensitive=True, write=True)
        compose(central_dir, "restart", "panel")
        lifecycle._panel_health(central_dir, central_cfg)

        panel_node_tok = self.root / "panel-self.token"
        tok_self_out = StringIO()
        with redirect_stdout(tok_self_out):
            lifecycle.rotate_token(central_dir, central_cfg, "setup-3x-ui")
        panel_self_token = tok_self_out.getvalue().split("Node API token: ", 1)[1].strip()

        token_file = self.root / "exit.token"
        token_file.write_text(f"{exit_token}\n", encoding="utf-8")
        token_file.chmod(0o600)

        resolve = socket.getaddrinfo
        self.enterContext(patch.object(socket, "getaddrinfo", side_effect=lambda h, *a, **kw: resolve(exit_ip if h == exit_host else h, *a, **kw)))

        with (
            patch.object(managed_mod, "operation_lock", lambda: patch.object(os, "geteuid", return_value=0)),
            patch.object(managed_mod, "managed_directory", return_value=central_dir),
        ):
            cli.main([
                "node", "add", "--name", "exit",
                "--url", f"https://{exit_host}:{exit_cfg['panel_port']}{exit_path}",
                "--token-file", str(token_file),
                "--inbound", "all",
                "--allow-private-address",
                "--install-dir", str(central_dir),
                "--non-interactive",
            ])

        self.assertEqual(len(self.saved_config()["panel_nodes"]), 1)
        # Verify both ephemeral admin auth works with 2FA AND panel's node-sync token stays valid.
        check_api = PanelAPI(PANEL, central_cfg["panel_port"], self.database()["webBasePath"])
        self.assertTrue(check_api.needs_two_factor())
        check_api.use_token(panel_self_token)
        self.assertIsInstance(check_api.call(transit.INBOUNDS, sensitive=True), list)

        # Wait for adopted inbounds and verify Hosts were auto-created without subscription_hosts in config.
        api = reconfigure._login(central_dir, central_cfg, {}, interactive=False)
        node_row = next(r for r in api.call(f"{NODES}/list") if not r.get("transitive") and r["name"] == "exit")
        deadline = time.monotonic() + 40
        adopted = []
        while time.monotonic() < deadline:
            adopted = [e for e in api.call(transit.INBOUNDS, sensitive=True) if e.get("nodeId") == node_row["id"]]
            if len(adopted) == 2:
                break
            time.sleep(0.5)
        self.assertEqual(len(adopted), 2)
        xhttp_row = next(e for e in adopted if e["port"] == exit_cfg["direct_xhttp_port"])
        host_entry, = api.call(f"panel/api/hosts/byInbound/{xhttp_row['id']}")
        self.assertEqual(host_entry["port"], exit_cfg["direct_xhttp_port"])

        # Corrupt host remark and run `node sync` without --config on 2FA panel -> must reconcile back.
        api.call(
            f"panel/api/hosts/update/{host_entry['groupId']}",
            host_entry | {"remark": "stale-remark"},
            sensitive=True,
            write=True,
        )
        with (
            patch.object(managed_mod, "operation_lock", lambda: patch.object(os, "geteuid", return_value=0)),
            patch.object(managed_mod, "managed_directory", return_value=central_dir),
        ):
            cli.main(["node", "sync", "--install-dir", str(central_dir), "--non-interactive"])
        api = reconfigure._login(central_dir, central_cfg, {}, interactive=False)
        restored_host, = api.call(f"panel/api/hosts/byInbound/{xhttp_row['id']}")
        self.assertEqual(restored_host["remark"], "exit")

    def test_install_auto_generates_credentials_on_empty_input(self) -> None:
        panel_port, sub_port = free_port(), free_port()
        while panel_port == sub_port:
            sub_port = free_port()
        cfg = validate_config({
            "role": "none", "domain": "example.org", "email": "ops@example.org", "https": "certbot",
            "install_dir": str(self.directory), "panel_port": panel_port, "subscription_port": sub_port,
            "reality": False, "direct_xhttp": False, "nftguard": {"enabled": False},
        })
        out = StringIO()
        with (
            patch("setup3ui.panel.bootstrap.os.isatty", return_value=True),
            patch("setup3ui.deploy.install.os.isatty", return_value=True),
            patch("builtins.input", return_value=""),
            patch("setup3ui.panel.bootstrap.getpass.getpass", return_value=""),
            redirect_stdout(out),
        ):
            install.install(cfg, port_plan(cfg), interactive=True)
        text = out.getvalue()
        gen_user = next(line.split("Panel username: ", 1)[1].strip() for line in text.splitlines() if "Panel username:" in line)
        gen_pass = next(line.split("Panel password: ", 1)[1].strip() for line in text.splitlines() if "Panel password:" in line)
        self.assertRegex(gen_user, r"^admin_[0-9a-f]{8}$")
        saved_text = (self.directory / "config.yml").read_text(encoding="utf-8")
        self.assertNotIn(gen_user, saved_text)
        self.assertNotIn(gen_pass, saved_text)
        api = PanelAPI(PANEL, panel_port, self.database()["webBasePath"])
        api.login(gen_user, gen_pass)
        self.assertIsInstance(api.call(transit.INBOUNDS, sensitive=True), list)

    def test_panel_node_sync_handles_adopted_renamed_inbounds_across_multiple_nodes(self) -> None:
        from setup3ui.deploy import managed as managed_mod

        network = f"multi-node-sync-{uuid4().hex[:8]}"
        docker("network", "create", network, capture=True)
        self.addCleanup(docker, "network", "rm", network, capture=True)
        self.enterContext(patch.object(install, "check_external_target_loop"))
        self.enterContext(patch.object(reconfigure, "check_external_target_loop"))

        node_specs = [
            ("EN1", "exit.example.org", self.root / "en1"),
            ("EN2", "transit.example.org", self.root / "en2"),
        ]
        launched: dict[str, tuple[dict, str, str, str]] = {}
        addresses: dict[str, str] = {}

        for node_name, host, node_dir in node_specs:
            self.directory = node_dir
            self.certs = node_dir / "certs" / "live" / host
            try:
                cfg = self.install_role(
                    "exit",
                    reality=True,
                    reality_port=8444,
                    reality_tag="in-8444-tcp",
                    reality_sni=["www.example.org"],
                    reality_target="www.example.org:443",
                    direct_xhttp=True,
                    direct_xhttp_enabled=True,
                    direct_xhttp_port=8443,
                    direct_xhttp_tag="in-8443-xhttp",
                    panel_domain=host,
                    reality_address=host,
                    direct_xhttp_address=host,
                    xui_settings_file=self.xui_file(subEnable=False),
                )
                lifecycle._panel_health(self.directory, cfg)
                tok_out = StringIO()
                with redirect_stdout(tok_out):
                    lifecycle.rotate_token(self.directory, cfg, "setup-3x-ui")
                tok = tok_out.getvalue().split("Node API token: ", 1)[1].strip()
                base_path = self.database()["webBasePath"]
            finally:
                self.clean_installation()

            cname = f"{network}-{node_name.lower()}"
            docker(
                "run", "-d", "--name", cname, "--network", network, "--network-alias", host,
                "--mount", f"type=bind,source={node_dir / 'db'},target=/etc/x-ui",
                "--mount", f"type=bind,source={node_dir / 'certs'},target=/certs,readonly",
                "-e", "XUI_ENABLE_FAIL2BAN=false", "-e", f"SSL_CERT_FILE=/certs/live/{host}/fullchain.pem",
                PANEL_IMAGE, capture=True,
            )
            self.addCleanup(docker, "rm", "-f", cname, capture=True)
            ip = docker(
                "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                cname, capture=True,
            ).stdout.strip()
            addresses[host] = ip
            tok_file = self.root / f"{node_name}.token"
            tok_file.write_text(f"{tok}\n", encoding="utf-8")
            tok_file.chmod(0o600)
            launched[node_name] = (cfg, tok, base_path, str(tok_file))

        central_dir = self.root / "central"
        self.directory = central_dir
        self.certs = central_dir / "certs" / "live" / PANEL
        render_compose = install.render_compose

        def include_fixture_dns(config):
            definition = yaml.safe_load(render_compose(config))
            panel = definition["services"]["panel"]
            panel["extra_hosts"] = [f"{host}:{ip}" for host, ip in addresses.items()]
            panel["volumes"].append(f"{self.chain}:/fixture-ca.pem:ro")
            panel["environment"]["SSL_CERT_FILE"] = "/fixture-ca.pem"
            return yaml.safe_dump(definition, sort_keys=False)

        with patch.object(install, "render_compose", include_fixture_dns):
            central_cfg = self.install_role("panel")

        resolve = socket.getaddrinfo
        self.enterContext(
            patch.object(socket, "getaddrinfo", side_effect=lambda h, *a, **kw: resolve(addresses.get(h, h), *a, **kw)),
        )

        # Register EN1 and EN2 with identical inbound tags/ports -> 3x-ui adopts/renames EN2 tags to n<id>-in-<port>-tcp.
        for node_name, host, _ in node_specs:
            cfg, _, base_path, tok_path = launched[node_name]
            with (
                patch.object(managed_mod, "operation_lock", lambda: patch.object(os, "geteuid", return_value=0)),
                patch.object(managed_mod, "managed_directory", return_value=central_dir),
            ):
                cli.main([
                    "node", "add", "--name", node_name,
                    "--url", f"https://{host}:{cfg['panel_port']}{base_path}",
                    "--token-file", tok_path,
                    "--inbound", "all",
                    "--allow-private-address",
                    "--install-dir", str(central_dir),
                    "--non-interactive",
                ])

        # Rename EN2's inbound tag and add a pinned-style inbound on EN2, then verify `node sync` reconciles cleanly.
        en2_cfg, _, en2_path, _ = launched["EN2"]
        en2_host = "transit.example.org"
        en2_api = PanelAPI(en2_host, en2_cfg["panel_port"], en2_path)
        en2_api.connection = HTTPSConnection(en2_host, en2_cfg["panel_port"], timeout=8)
        en2_api.login(AUTH["admin_username"], AUTH["admin_password"])
        en2_tcp = next(r for r in en2_api.call(transit.INBOUNDS, sensitive=True) if r["port"] == 8444)
        en2_tcp_upd = dict(en2_tcp) | {"tag": "in-8444-tcp-en2"}
        en2_api.call(f"panel/api/inbounds/update/{en2_tcp['id']}", en2_tcp_upd, sensitive=True, write=True)
        en2_pinned = dict(en2_tcp)
        for key in ("id", "up", "down"):
            en2_pinned.pop(key, None)
        en2_pinned["port"] = 8454
        en2_pinned["tag"] = "in-8454-tcp-en3"
        en2_pinned["remark"] = "pinned-en3"
        en2_api.call("panel/api/inbounds/add", en2_pinned, sensitive=True, write=True)

        with (
            patch.object(managed_mod, "operation_lock", lambda: patch.object(os, "geteuid", return_value=0)),
            patch.object(managed_mod, "managed_directory", return_value=central_dir),
        ):
            cli.main(["node", "sync", "--install-dir", str(central_dir), "--non-interactive"])

        api = reconfigure._login(central_dir, central_cfg, {}, interactive=False)
        en2_row = next(r for r in api.call(f"{NODES}/list") if not r.get("transitive") and r["name"] == "EN2")
        deadline = time.monotonic() + 40
        en2_synced = []
        while time.monotonic() < deadline:
            en2_synced = [e for e in api.call(transit.INBOUNDS, sensitive=True) if e.get("nodeId") == en2_row["id"]]
            if {e["port"] for e in en2_synced} == {8443, 8444, 8454}:
                break
            time.sleep(0.5)
        self.assertEqual({e["port"] for e in en2_synced}, {8443, 8444, 8454})

        # Second node sync must succeed idempotently (including with adopted n<id>- tags already in row.inboundTags).
        with (
            patch.object(managed_mod, "operation_lock", lambda: patch.object(os, "geteuid", return_value=0)),
            patch.object(managed_mod, "managed_directory", return_value=central_dir),
        ):
            cli.main(["node", "sync", "--name", "EN2", "--install-dir", str(central_dir), "--non-interactive"])

    def test_node_add_with_auth_file_mints_token_and_node_list(self) -> None:
        from setup3ui.deploy import managed as managed_mod

        network = f"node-auth-{uuid4().hex[:8]}"
        docker("network", "create", network, capture=True)
        self.addCleanup(docker, "network", "rm", network, capture=True)
        self.enterContext(patch.object(install, "check_external_target_loop"))
        self.enterContext(patch.object(reconfigure, "check_external_target_loop"))

        exit_dir = self.root / "exit"
        central_dir = self.root / "central"
        exit_host = "exit.example.org"

        self.directory = exit_dir
        self.certs = exit_dir / "certs" / "live" / exit_host
        try:
            exit_cfg = self.install_role(
                "exit",
                reality=True,
                reality_port=8444,
                reality_sni=["www.example.org"],
                reality_target="www.example.org:443",
                direct_xhttp=True,
                direct_xhttp_enabled=True,
                direct_xhttp_port=8443,
                panel_domain=exit_host,
                direct_xhttp_address=exit_host,
                xui_settings_file=self.xui_file(subEnable=False),
            )
            lifecycle._panel_health(self.directory, exit_cfg)
            exit_path = self.database()["webBasePath"]
        finally:
            self.clean_installation()

        exit_cname = f"{network}-exit"
        docker(
            "run", "-d", "--name", exit_cname, "--network", network, "--network-alias", exit_host,
            "--mount", f"type=bind,source={exit_dir / 'db'},target=/etc/x-ui",
            "--mount", f"type=bind,source={exit_dir / 'certs'},target=/certs,readonly",
            "-e", "XUI_ENABLE_FAIL2BAN=false", "-e", f"SSL_CERT_FILE=/certs/live/{exit_host}/fullchain.pem",
            PANEL_IMAGE, capture=True,
        )
        self.addCleanup(docker, "rm", "-f", exit_cname, capture=True)
        exit_ip = docker(
            "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            exit_cname, capture=True,
        ).stdout.strip()

        self.directory = central_dir
        self.certs = central_dir / "certs" / "live" / PANEL
        render_compose = install.render_compose

        def include_fixture_dns(config):
            definition = yaml.safe_load(render_compose(config))
            panel = definition["services"]["panel"]
            panel["extra_hosts"] = [f"{exit_host}:{exit_ip}"]
            panel["volumes"].append(f"{self.chain}:/fixture-ca.pem:ro")
            panel["environment"]["SSL_CERT_FILE"] = "/fixture-ca.pem"
            return yaml.safe_dump(definition, sort_keys=False)

        with patch.object(install, "render_compose", include_fixture_dns):
            self.install_role("panel")

        resolve = socket.getaddrinfo
        self.enterContext(
            patch.object(socket, "getaddrinfo", side_effect=lambda h, *a, **kw: resolve(exit_ip if h == exit_host else h, *a, **kw)),
        )

        auth_file = self.root / "exit-auth.yml"
        auth_file.write_text(yaml.safe_dump(AUTH), encoding="utf-8")
        # Run `node add` with --url + --auth-file ONLY (no --name, no --token-file, no --inbound).
        with (
            patch.object(managed_mod, "operation_lock", lambda: patch.object(os, "geteuid", return_value=0)),
            patch.object(managed_mod, "managed_directory", return_value=central_dir),
        ):
            cli.main([
                "node", "add",
                "--url", f"https://{exit_host}:{exit_cfg['panel_port']}{exit_path}",
                "--auth-file", str(auth_file),
                "--allow-private-address",
                "--install-dir", str(central_dir),
                "--non-interactive",
            ])

        saved_cfg = self.saved_config()
        self.assertEqual(len(saved_cfg["panel_nodes"]), 1)
        self.assertEqual(saved_cfg["panel_nodes"][0]["name"], "exit")
        self.assertEqual(saved_cfg["panel_nodes"][0]["inbounds"], ["all"])
        minted_token_path = Path(saved_cfg["panel_nodes"][0]["token_file"])
        self.assertEqual(minted_token_path, central_dir / "tokens" / "exit.token")
        self.assertEqual(minted_token_path.stat().st_mode & 0o777, 0o600)

        list_out = StringIO()
        with (
            patch.object(managed_mod, "operation_lock", lambda: patch.object(os, "geteuid", return_value=0)),
            patch.object(managed_mod, "managed_directory", return_value=central_dir),
            redirect_stdout(list_out),
        ):
            cli.main(["node", "list", "--json", "--install-dir", str(central_dir)])
        self.assertEqual(json.loads(list_out.getvalue())[0]["name"], "exit")
