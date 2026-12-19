"""Integration tests for F-005 pinned transit exits, Caddy :8443 L4, and FAILBACK defaults."""

from __future__ import annotations

import base64
import contextlib
import http.client
import io
import json
import os
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

import yaml

from setup3ui.config import port_plan, read_config, validate_config
from setup3ui.deploy import install as setup
from setup3ui.deploy import reconfigure
from setup3ui.deploy.caddy import render_caddy
from setup3ui.panel import inbounds as xray_inbounds
from setup3ui.panel import roles, tls as panel_tls
from setup3ui.panel.api import PanelAPI
from setup3ui.panel.clients import prepare_client
from setup3ui.panel.health import verify_local_reality_target
from setup3ui.panel.vless import vless_outbound
from tests.integration.test_transit_local_target import _free_port, _start_dns_server


def _start_xray_socks_exit(name: str, port: int, hosts: dict[str, str]) -> tuple[str, Path]:
    cfg = Path(tempfile.gettempdir()) / f"{name}.json"
    cfg.write_text(
        json.dumps({
            "dns": {"hosts": hosts},
            "inbounds": [{"port": port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": True}}],
            "outbounds": [{"protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}}],
        }),
        encoding="utf-8",
    )
    subprocess.run(
        [
            "docker", "run", "-d", "--name", name, "--network", "host",
            "--mount", f"type=bind,source={cfg},target=/fixture.json,readonly",
            "--entrypoint", "/bin/sh", "ghcr.io/mhsanaei/3x-ui:latest", "-ec",
            'set -- /app/bin/xray-linux-*; exec "$1" run -config /fixture.json',
        ],
        check=True,
        capture_output=True,
    )
    return name, cfg


def _socks_http_get(socks_port: int, host: str, http_port: int) -> bytes:
    with socket.create_connection(("127.0.0.1", socks_port), timeout=5) as sc:
        sc.sendall(b"\x05\x01\x00")
        if sc.recv(2) != b"\x05\x00":
            raise AssertionError("SOCKS5 handshake failed")
        host_bytes = host.encode("ascii")
        req = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + http_port.to_bytes(2, "big")
        sc.sendall(req)
        reply = sc.recv(10)
        if reply[:2] != b"\x05\x00":
            raise AssertionError(f"SOCKS5 connect failed: {reply!r}")
        sc.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        body = b""
        while chunk := sc.recv(4096):
            body += chunk
        return body


class PinnedExitsIntegrationTests(TestCase):
    def _pebble_env(self, root: Path):
        pebble_dir = root / "pebble-files"
        pebble_dir.mkdir(exist_ok=True)
        pebble_crt = pebble_dir / "pebble.crt"
        pebble_key = pebble_dir / "pebble.key"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-keyout", str(pebble_key), "-out", str(pebble_crt),
                "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
            ],
            check=True,
            capture_output=True,
        )
        (pebble_dir / "pebble.json").write_text(
            json.dumps({
                "pebble": {
                    "listenAddress": "127.0.0.1:14000",
                    "managementListenAddress": "127.0.0.1:15000",
                    "certificate": "/fixture/pebble.crt",
                    "privateKey": "/fixture/pebble.key",
                    "httpPort": 80,
                    "tlsPort": 443,
                }
            }),
            encoding="utf-8",
        )
        dns_port, dns_stop, dns_threads = _start_dns_server()
        self.addCleanup(lambda: (dns_stop.set(), [t.join(timeout=2) for t in dns_threads]))
        pebble_name = f"pebble-{root.name}"
        subprocess.run(
            [
                "docker", "run", "-d", "--name", pebble_name, "--network", "host",
                "-e", "PEBBLE_VA_NOSLEEP=1", "-e", "PEBBLE_WFE_NONCEREJECT=0",
                "-v", f"{pebble_dir}:/fixture:ro",
                "ghcr.io/letsencrypt/pebble:latest",
                "-config", "/fixture/pebble.json", "-dnsserver", f"127.0.0.1:{dns_port}",
            ],
            check=True,
            capture_output=True,
        )
        self.addCleanup(lambda: subprocess.run(["docker", "rm", "-f", "-v", pebble_name], capture_output=True))
        pebble_ca = root / "pebble-root.crt"
        pebble_ctx = ssl._create_unverified_context()
        for _ in range(30):
            try:
                conn = http.client.HTTPSConnection("127.0.0.1", 15000, timeout=2, context=pebble_ctx)
                conn.request("GET", "/roots/0")
                resp = conn.getresponse()
                if resp.status == 200:
                    pebble_ca.write_bytes(resp.read())
                    conn.close()
                    break
                conn.close()
            except OSError:
                time.sleep(0.3)
        self.assertTrue(pebble_ca.is_file(), "Pebble did not become ready")
        return pebble_crt, pebble_ca

    def _pebble_wrappers(self, pebble_crt: Path, transit_dir: Path, allow_ports: list[int]):
        def pebble_caddy(
            cfg, *, staging_local_target=None, staging_warp_local_target=None, staging_pinned_targets=(),
        ):
            rendered = render_caddy(
                cfg,
                staging_local_target=staging_local_target,
                staging_warp_local_target=staging_warp_local_target,
                staging_pinned_targets=staging_pinned_targets,
            )
            return rendered.replace(
                "\t\tissuer acme {\n\t\t\tdisable_tlsalpn_challenge\n\t\t}",
                "\t\tissuer acme {\n"
                "\t\t\tdir https://127.0.0.1:14000/dir\n"
                "\t\t\ttrusted_roots /pebble/pebble.crt\n"
                "\t\t\tdisable_tlsalpn_challenge\n"
                "\t\t}",
            )

        def docker_with_pebble(*argv, capture=False, input_text=None):
            args = list(argv)
            if args[0] == "compose":
                fidx = args.index("-f") + 1
                cfile = Path(args[fidx])
                doc = yaml.safe_load(cfile.read_text())
                if "caddy" in doc["services"]:
                    doc["services"]["caddy"]["volumes"].append(f"{pebble_crt}:/pebble/pebble.crt:ro")
                test_cfile = cfile.with_name("compose-pebble.yml")
                test_cfile.write_text(yaml.safe_dump(doc))
                args[fidx] = str(test_cfile)
            return subprocess.run(["docker", *args], check=True, text=True, capture_output=capture, input=input_text)

        actual_configure = setup.configure_panel_tls

        def allow_loopback_freedom(*args, **kwargs):
            res = actual_configure(*args, **kwargs)
            with closing(sqlite3.connect(transit_dir / "db/x-ui.db")) as db, db:
                tpl = json.loads(db.execute("SELECT value FROM settings WHERE key='xrayTemplateConfig'").fetchone()[0])
                for ob in tpl["outbounds"]:
                    if ob["protocol"] == "freedom":
                        ob.setdefault("settings", {})["finalRules"] = [
                            {"action": "allow", "ip": ["127.0.0.1"], "port": str(p)}
                            for p in allow_ports
                        ]
                        break
                db.execute("UPDATE settings SET value=? WHERE key='xrayTemplateConfig'", (json.dumps(tpl),))
            return res

        return pebble_caddy, docker_with_pebble, allow_loopback_freedom

    def test_two_pinned_exits_caddyl4_443_8443_and_migration(self) -> None:
        temp_ctx = tempfile.TemporaryDirectory(prefix="3xui-pinned-e2e-")
        self.addCleanup(temp_ctx.cleanup)
        root = Path(temp_ctx.name).resolve()
        root.chmod(0o755)
        pebble_crt, pebble_ca = self._pebble_env(root)

        def make_http_server(payload: bytes) -> ThreadingHTTPServer:
            class Handler(BaseHTTPRequestHandler):
                def do_GET(self) -> None:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(payload)

                def log_message(self, *_args) -> None:
                    pass

            srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(lambda s=srv: (s.shutdown(), s.server_close()))
            return srv

        srv_a = make_http_server(b"from-exit-a")
        srv_b = make_http_server(b"from-exit-b")
        srv_ru = make_http_server(b"from-ru-direct")
        probe_srv = make_http_server(b"")

        # Start two isolated Xray SOCKS exits.
        exit_a_port = _free_port()
        exit_b_port = _free_port()
        name_a, cfg_a = _start_xray_socks_exit(f"exit-a-{root.name}", exit_a_port, {"target.example.net": "127.0.0.1"})
        name_b, cfg_b = _start_xray_socks_exit(f"exit-b-{root.name}", exit_b_port, {"target.example.net": "127.0.0.1"})
        self.addCleanup(lambda: (subprocess.run(["docker", "rm", "-f", "-v", name_a], capture_output=True), cfg_a.unlink(missing_ok=True)))
        self.addCleanup(lambda: (subprocess.run(["docker", "rm", "-f", "-v", name_b], capture_output=True), cfg_b.unlink(missing_ok=True)))

        out_a = root / "exit-a.json"
        out_b = root / "exit-b.json"
        out_a.write_text(json.dumps({"tag": "exit-a", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": exit_a_port}]}}))
        out_b.write_text(json.dumps({"tag": "exit-b", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": exit_b_port}]}}))

        routing_file = root / "transit-routing.json"
        routing_file.write_text(json.dumps({
            "domainStrategy": "IPOnDemand",
            "rules": [
                {"type": "field", "domain": ["domain:target.example.net"], "balancerTag": "proxy"},
                {"type": "field", "domain": ["domain:ru-direct.example.net"], "outboundTag": "direct"},
            ],
        }))
        dns_file = root / "transit-dns.json"
        dns_file.write_text(json.dumps({"servers": ["1.1.1.1"]}))

        transit_dir = root / "transit"
        domain = "ru1.example.org"
        panel_domain = "master.ru1.example.org"
        sub_domain = "gateway.ru1.example.org"
        pebble_caddy, docker_with_pebble, allow_loopback = self._pebble_wrappers(
            pebble_crt, transit_dir, [9443, 9450, 9451, srv_ru.server_port],
        )

        # 1. Install legacy transit (pinned_exits_enabled: False, direct *:8443).
        legacy_cfg = validate_config({
            "role": "transit",
            "domain": domain,
            "email": "ops@example.org",
            "install_dir": str(transit_dir),
            "nftguard": {"enabled": False},
            "admin_username": "fixture",
            "admin_password": "fixture-password",
            "pinned_exits_enabled": False,
            "routing_file": str(routing_file),
            "dns_file": str(dns_file),
            "transit": {"outbound_files": [str(out_a)]},
        })
        self.addCleanup(lambda: subprocess.run(
            ["docker", "compose", "--project-directory", str(transit_dir), "-f", str(transit_dir / "compose.yml"), "down", "-v"],
            capture_output=True,
        ))
        with (
            patch.dict(os.environ, {"SSL_CERT_FILE": str(pebble_ca)}),
            patch.object(os, "geteuid", return_value=0),
            patch.object(setup, "prepare_docker"),
            patch.object(setup, "discover_panels", return_value=[]),
            patch.object(setup, "grant_installation_access"),
            patch.object(setup, "check_dns"),
            patch.object(setup, "check_host"),
            patch.object(setup, "check_root_owned_directory"),
            patch.object(setup, "configure_panel_tls", allow_loopback),
            patch.object(setup, "render_caddy", pebble_caddy),
            patch.object(setup, "docker", docker_with_pebble),
            patch.object(panel_tls, "docker", docker_with_pebble),
            patch.object(xray_inbounds, "docker", docker_with_pebble),
            patch.object(roles, "TRANSIT_PROBE_URL", f"http://127.0.0.1:{probe_srv.server_port}/probe"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            setup.install(legacy_cfg, port_plan(legacy_cfg), interactive=False)

        # 2. Migrate in-place to F-005 with 2 pinned exits + rollback check on failure.
        f005_cfg = validate_config({
            "role": "transit",
            "domain": domain,
            "email": "ops@example.org",
            "install_dir": str(transit_dir),
            "nftguard": {"enabled": False},
            "routing_file": str(routing_file),
            "dns_file": str(dns_file),
            "transit": {"outbound_files": [str(out_a), str(out_b)]},
        })
        saved_legacy = read_config(transit_dir / "config.yml", False, installed=True)
        with (
            patch.dict(os.environ, {"SSL_CERT_FILE": str(pebble_ca)}),
            patch.object(reconfigure, "check_dns"),
            patch.object(reconfigure, "tcp_listeners", return_value=[]),
            patch.object(reconfigure, "render_caddy", pebble_caddy),
            patch.object(reconfigure, "verify_local_reality_target", side_effect=[None, ValueError("forced-rollback")]),
            patch.object(roles, "TRANSIT_PROBE_URL", f"http://127.0.0.1:{probe_srv.server_port}/probe"),
            contextlib.redirect_stdout(io.StringIO()),
            self.assertRaisesRegex(ValueError, "forced-rollback"),
        ):
            reconfigure.apply_config(
                transit_dir, saved_legacy, f005_cfg,
                {"admin_username": "fixture", "admin_password": "fixture-password"},
                interactive=False,
            )
        self.assertFalse(read_config(transit_dir / "config.yml", False, installed=True)["pinned_exits_enabled"])

        # Now apply F-005 migration cleanly.
        with (
            patch.dict(os.environ, {"SSL_CERT_FILE": str(pebble_ca)}),
            patch.object(reconfigure, "check_dns"),
            patch.object(reconfigure, "tcp_listeners", return_value=[]),
            patch.object(reconfigure, "render_caddy", pebble_caddy),
            patch.object(roles, "TRANSIT_PROBE_URL", f"http://127.0.0.1:{probe_srv.server_port}/probe"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            reconfigure.apply_config(
                transit_dir, saved_legacy, f005_cfg,
                {"admin_username": "fixture", "admin_password": "fixture-password"},
                interactive=False,
            )

        with patch.dict(os.environ, {"SSL_CERT_FILE": str(pebble_ca)}):
            verify_local_reality_target("exit-a.ru1.example.org", 9450, transit_dir / "www", timeout=15)
            verify_local_reality_target("exit-b.ru1.example.org", 9451, transit_dir / "www", timeout=15)

        with closing(sqlite3.connect(transit_dir / "db/x-ui.db")) as db:
            db_settings = dict(db.execute("SELECT key, value FROM settings"))
            rows = {
                tag: (enable, listen, port)
                for tag, enable, listen, port in db.execute("SELECT tag, enable, listen, port FROM inbounds")
            }
        self.assertEqual(rows["in-8446-xhttp"], (1, "127.0.0.1", 8446))
        self.assertEqual(rows["in-8450-tcp-exit-a"], (1, "127.0.0.1", 8450))
        self.assertEqual(rows["in-8451-xhttp-exit-a"], (0, "127.0.0.1", 8451))
        self.assertEqual(rows["in-8452-tcp-exit-b"], (1, "127.0.0.1", 8452))
        self.assertEqual(rows["in-8453-xhttp-exit-b"], (0, "127.0.0.1", 8453))

        # 3. Attach a client to all inbounds and verify subscription hides disabled failbacks.
        ctx = ssl.create_default_context(cafile=str(pebble_ca))
        with patch.dict(os.environ, {"SSL_CERT_FILE": str(pebble_ca)}):
            api = PanelAPI(panel_domain, 443, db_settings["webBasePath"])
            api.login("fixture", "fixture-password")
            all_inbounds = api.call("panel/api/inbounds/list", sensitive=True)
            inbound_ids = [item["id"] for item in all_inbounds]
            api.call("panel/api/clients/add", {
                "inboundIds": inbound_ids,
                "client": {"id": "11111111-1111-4111-8111-111111111111", "email": "e2e-user", "enable": True, "subId": "sube2e", "flow": "xtls-rprx-vision"},
            }, sensitive=True, write=True)

        def fetch_links() -> list[str]:
            with socket.create_connection(("127.0.0.1", 443), timeout=3) as s, ctx.wrap_socket(s, server_hostname=sub_domain) as ts:
                ts.sendall(f"GET {db_settings['subPath']}sube2e HTTP/1.1\r\nHost: {sub_domain}\r\nConnection: close\r\n\r\n".encode())
                r = http.client.HTTPResponse(ts)
                r.begin()
                self.assertEqual(r.status, 200)
                raw_sub = base64.b64decode(r.read()).decode("utf-8")
            return [line.strip() for line in raw_sub.splitlines() if line.strip()]

        links = fetch_links()
        self.assertEqual(len(links), 4)
        for link in links:
            self.assertNotIn("127.0.0.1", link)
            self.assertNotIn("8446", link)
            self.assertNotIn("8450", link)
            self.assertNotIn("8451", link)

        # Verify all 4 enabled links end-to-end through Xray!
        client_cfg = {"inbounds": [], "outbounds": [], "routing": {"rules": []}}
        by_sni = {}
        for idx, link in enumerate(links):
            ob = vless_outbound(link)
            sni = ob["streamSettings"]["realitySettings"]["serverName"]
            net = ob["streamSettings"]["network"]
            ob["settings"]["vnext"][0]["address"] = "127.0.0.1"
            sp = _free_port()
            by_sni[(sni, net)] = sp
            client_cfg["inbounds"].append({"tag": f"in-{idx}", "listen": "127.0.0.1", "port": sp, "protocol": "socks", "settings": {"auth": "noauth"}})
            client_cfg["outbounds"].append(ob | {"tag": f"out-{idx}"})
            client_cfg["routing"]["rules"].append({"type": "field", "inboundTag": [f"in-{idx}"], "outboundTag": f"out-{idx}"})
        client_json = root / "client-xray.json"
        client_json.write_text(json.dumps(client_cfg))
        client_name = f"client-{root.name}"
        subprocess.run(
            [
                "docker", "run", "-d", "--name", client_name, "--network", "host",
                "--mount", f"type=bind,source={client_json},target=/client.json,readonly",
                "--entrypoint", "/bin/sh", "ghcr.io/mhsanaei/3x-ui:latest", "-ec",
                'set -- /app/bin/xray-linux-*; exec "$1" run -config /client.json',
            ],
            check=True,
            capture_output=True,
        )
        self.addCleanup(lambda: subprocess.run(["docker", "rm", "-f", client_name], capture_output=True))
        time.sleep(1.5)

        self.assertIn(b"from-exit-a", _socks_http_get(by_sni[("exit-a.ru1.example.org", "tcp")], "target.example.net", srv_a.server_port))
        self.assertIn(b"from-exit-b", _socks_http_get(by_sni[("exit-b.ru1.example.org", "tcp")], "target.example.net", srv_b.server_port))
        self.assertIn(b"from-exit-a", _socks_http_get(by_sni[("ru1.example.org", "xhttp")], "target.example.net", srv_a.server_port))
        with patch.dict(os.environ, {"SSL_CERT_FILE": str(pebble_ca)}):
            for tag in ("in-8450-tcp-exit-a", "in-8451-xhttp-exit-a"):
                rt = api.call(
                    "panel/api/xray/routeTest",
                    {"domain": "ru-direct.example.net", "inboundTag": tag, "port": 443, "network": "tcp"},
                    form=True,
                    sensitive=True,
                )
                self.assertEqual(rt.get("outboundTag"), "direct")

        # 4. Enable exit-a TRANSIT FAILBACK via reconfigure and verify Caddy :8443 L4 routes it immediately.
        fb_cfg = validate_config({
            "role": "transit",
            "domain": domain,
            "email": "ops@example.org",
            "install_dir": str(transit_dir),
            "nftguard": {"enabled": False},
            "routing_file": str(routing_file),
            "dns_file": str(dns_file),
            "transit": {"outbound_files": [str(out_a), str(out_b)]},
            "pinned_exits": [{"exit": "exit-a", "failback_enabled": True, "failback_exclude_from_sub": False}],
        })
        with (
            patch.dict(os.environ, {"SSL_CERT_FILE": str(pebble_ca)}),
            patch.object(reconfigure, "check_dns"),
            patch.object(reconfigure, "tcp_listeners", return_value=[]),
            patch.object(reconfigure, "render_caddy", pebble_caddy),
            patch.object(roles, "TRANSIT_PROBE_URL", f"http://127.0.0.1:{probe_srv.server_port}/probe"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            reconfigure.apply_config(
                transit_dir, f005_cfg, fb_cfg,
                {"admin_username": "fixture", "admin_password": "fixture-password"},
                interactive=False,
            )
        time.sleep(1.5)
        links_after = fetch_links()
        self.assertEqual(len(links_after), 5)
        fb_link = next(link for link in links_after if "sni=exit-a.ru1.example.org" in link and "type=xhttp" in link)
        fb_ob = vless_outbound(fb_link)
        fb_ob["settings"]["vnext"][0]["address"] = "127.0.0.1"
        sp_fb = _free_port()
        fb_json = root / "fb-client.json"
        fb_json.write_text(json.dumps({
            "inbounds": [{"tag": "in-fb", "listen": "127.0.0.1", "port": sp_fb, "protocol": "socks", "settings": {"auth": "noauth"}}],
            "outbounds": [fb_ob],
        }))
        fb_name = f"fb-{root.name}"
        subprocess.run(
            [
                "docker", "run", "-d", "--name", fb_name, "--network", "host",
                "--mount", f"type=bind,source={fb_json},target=/client.json,readonly",
                "--entrypoint", "/bin/sh", "ghcr.io/mhsanaei/3x-ui:latest", "-ec",
                'set -- /app/bin/xray-linux-*; exec "$1" run -config /client.json',
            ],
            check=True,
            capture_output=True,
        )
        self.addCleanup(lambda: subprocess.run(["docker", "rm", "-f", fb_name], capture_output=True))
        time.sleep(1.5)
        self.assertIn(b"from-exit-a", _socks_http_get(sp_fb, "target.example.net", srv_a.server_port))

        # 5. Real F-007 + F-009 + I-004: list exits, remove exit-b positionally (ephemeral admin token), verify exit-a works, then remove exit-a.
        from setup3ui import cli
        from setup3ui.deploy import managed as managed_mod

        list_out = io.StringIO()
        with (
            patch.object(managed_mod, "managed_directory", return_value=transit_dir),
            contextlib.redirect_stdout(list_out),
        ):
            cli.main(["exit", "list", "--json", "--install-dir", str(transit_dir)])
        listed = json.loads(list_out.getvalue())
        self.assertEqual([item["slug"] for item in listed], ["exit-a", "exit-b"])

        with (
            patch.dict(os.environ, {"SSL_CERT_FILE": str(pebble_ca)}),
            patch.object(managed_mod, "operation_lock", contextlib.nullcontext),
            patch.object(managed_mod, "managed_directory", return_value=transit_dir),
            patch.object(reconfigure, "check_dns"),
            patch.object(reconfigure, "tcp_listeners", return_value=[]),
            patch.object(reconfigure, "render_caddy", pebble_caddy),
            patch.object(roles, "TRANSIT_PROBE_URL", f"http://127.0.0.1:{probe_srv.server_port}/probe"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            cli.main(["exit", "remove", "--name", "exit-b", "--yes", "--install-dir", str(transit_dir), "--non-interactive"])

        time.sleep(1.5)
        with patch.dict(os.environ, {"SSL_CERT_FILE": str(pebble_ca)}):
            remaining_tags = {row["tag"] for row in api.call("panel/api/inbounds/list", sensitive=True)}
        self.assertNotIn("in-8452-tcp-exit-b", remaining_tags)
        self.assertNotIn("in-8453-xhttp-exit-b", remaining_tags)
        self.assertIn("in-8450-tcp-exit-a", remaining_tags)
        self.assertNotIn("exit-b.ru1.example.org", (transit_dir / "caddy-config" / "Caddyfile").read_text(encoding="utf-8"))
        self.assertIn(b"from-exit-a", _socks_http_get(by_sni[("exit-a.ru1.example.org", "tcp")], "target.example.net", srv_a.server_port))

        with (
            patch.dict(os.environ, {"SSL_CERT_FILE": str(pebble_ca)}),
            patch.object(managed_mod, "operation_lock", contextlib.nullcontext),
            patch.object(managed_mod, "managed_directory", return_value=transit_dir),
            patch.object(reconfigure, "check_dns"),
            patch.object(reconfigure, "tcp_listeners", return_value=[]),
            patch.object(reconfigure, "render_caddy", pebble_caddy),
            patch.object(roles, "TRANSIT_PROBE_URL", f"http://127.0.0.1:{probe_srv.server_port}/probe"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            cli.main(["exit", "remove", "--name", "exit-a", "--yes", "--install-dir", str(transit_dir), "--non-interactive"])

        final_cfg = read_config(transit_dir / "config.yml", False, installed=True)
        self.assertTrue(final_cfg["transit"]["allow_pending_exits"])
        self.assertEqual(final_cfg["transit"]["outbound_files"], [])
        with patch.dict(os.environ, {"SSL_CERT_FILE": str(pebble_ca)}):
            rt_blocked = api.call(
                "panel/api/xray/routeTest",
                {"ip": "1.1.1.1", "inboundTag": "in-8444-tcp", "port": 443, "network": "tcp"},
                form=True,
                sensitive=True,
            )
            self.assertEqual(rt_blocked.get("outboundTag"), "blocked")
