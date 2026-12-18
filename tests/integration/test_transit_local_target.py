"""Integration test for transit local REALITY SNI/target with Pebble, Caddy, 3x-ui, and Xray."""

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
from setup3ui.deploy.managed import compose
from setup3ui.diagnostics.connections import _probe
from setup3ui.panel import inbounds as xray_inbounds
from setup3ui.panel import tls as panel_tls
from setup3ui.panel.api import PanelAPI
from setup3ui.panel.clients import prepare_client
from setup3ui.panel.health import verify_local_reality_target
from setup3ui.panel.nodes import apply_nodes, prepare_nodes
from setup3ui.panel.vless import vless_outbound
from setup3ui.panel import roles


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _build_dns_reply(data: bytes, ip_bytes: bytes) -> bytes | None:
    if len(data) < 12:
        return None
    pos = 12
    while pos < len(data) and data[pos] != 0:
        pos += 1 + data[pos]
    if pos + 5 > len(data):
        return None
    qtype = int.from_bytes(data[pos + 1 : pos + 3], "big")
    question = data[12 : pos + 5]
    txid = data[:2]
    flags = b"\x81\x80"
    if qtype == 1:
        header = txid + flags + b"\x00\x01\x00\x01\x00\x00\x00\x00"
        answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + ip_bytes
        return header + question + answer
    header = txid + flags + b"\x00\x01\x00\x00\x00\x00\x00\x00"
    return header + question


def _start_dns_server(answer_ip: str = "127.0.0.1") -> tuple[int, threading.Event, list[threading.Thread]]:
    """Serve A=127.0.0.1 (and empty AAAA) over UDP and TCP for Pebble ACME HTTP-01 validation."""
    tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp_sock.bind(("127.0.0.1", 0))
    tcp_sock.listen(16)
    tcp_sock.settimeout(0.2)
    port = tcp_sock.getsockname()[1]

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.bind(("127.0.0.1", port))
    udp_sock.settimeout(0.2)

    stop = threading.Event()
    ip_bytes = socket.inet_aton(answer_ip)

    def serve_udp() -> None:
        with udp_sock:
            while not stop.is_set():
                try:
                    data, addr = udp_sock.recvfrom(4096)
                except TimeoutError:
                    continue
                reply = _build_dns_reply(data, ip_bytes)
                if reply:
                    udp_sock.sendto(reply, addr)

    def serve_tcp() -> None:
        with tcp_sock:
            while not stop.is_set():
                try:
                    conn, _ = tcp_sock.accept()
                except TimeoutError:
                    continue
                with conn:
                    conn.settimeout(2.0)
                    length_raw = conn.recv(2)
                    if len(length_raw) < 2:
                        continue
                    size = int.from_bytes(length_raw, "big")
                    data = b""
                    while len(data) < size:
                        chunk = conn.recv(size - len(data))
                        if not chunk:
                            break
                        data += chunk
                    reply = _build_dns_reply(data, ip_bytes)
                    if reply:
                        conn.sendall(len(reply).to_bytes(2, "big") + reply)

    threads = [
        threading.Thread(target=serve_udp, daemon=True),
        threading.Thread(target=serve_tcp, daemon=True),
    ]
    for thread in threads:
        thread.start()
    return port, stop, threads


class TransitLocalTargetIntegrationTests(TestCase):
    def test_transit_local_target_pebble_end_to_end(self) -> None:
        temp_ctx = tempfile.TemporaryDirectory(prefix="3xui-transit-local-")
        self.addCleanup(temp_ctx.cleanup)
        td = temp_ctx.name
        if True:
            root = Path(td).resolve()
            root.chmod(0o755)
            transit_dir = root / "transit"
            panel_dir = root / "panel"
            domain = "ru1.example.org"
            panel_domain = "master.ru1.example.org"
            sub_domain = "gateway.ru1.example.org"
            pebble_name = f"pebble-{root.name}"
            exit_name = f"exit-{root.name}"
            ext_target_name = f"ext-{root.name}"

            # 1. Generate Pebble TLS cert + key in an isolated directory so _check_database_is_offline ignores it.
            pebble_dir = root / "pebble-files"
            pebble_dir.mkdir()
            pebble_crt = pebble_dir / "pebble.crt"
            pebble_key = pebble_dir / "pebble.key"
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-keyout", str(pebble_key), "-out", str(pebble_crt),
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
                ],
                check=True, capture_output=True,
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

            # Start Pebble on host network using our local UDP DNS server.
            subprocess.run(
                [
                    "docker", "run", "-d", "--name", pebble_name, "--network", "host",
                    "-e", "PEBBLE_VA_NOSLEEP=1", "-e", "PEBBLE_WFE_NONCEREJECT=0",
                    "-v", f"{pebble_dir}:/fixture:ro",
                    "ghcr.io/letsencrypt/pebble:latest",
                    "-config", "/fixture/pebble.json", "-dnsserver", f"127.0.0.1:{dns_port}",
                ],
                check=True, capture_output=True,
            )
            self.addCleanup(lambda: subprocess.run(["docker", "rm", "-f", "-v", pebble_name], capture_output=True))

            # Wait for Pebble /dir and fetch Pebble root CA for TLS verification.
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

            # 2. Start local HTTP target + Xray SOCKS exit + probe server.
            class OkHandler(BaseHTTPRequestHandler):
                def do_GET(self) -> None:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(b"transit-e2e-ok")

                def log_message(self, *_args) -> None:
                    pass

            class ProbeHandler(BaseHTTPRequestHandler):
                def do_GET(self) -> None:
                    self.send_response(204)
                    self.end_headers()

                def log_message(self, *_args) -> None:
                    pass

            target_http = ThreadingHTTPServer(("127.0.0.1", 0), OkHandler)
            probe_http = ThreadingHTTPServer(("127.0.0.1", 0), ProbeHandler)
            for srv in (target_http, probe_http):
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                self.addCleanup(lambda s=srv: (s.shutdown(), s.server_close()))

            exit_port = _free_port()
            exit_cfg = root / "exit-xray.json"
            exit_cfg.write_text(json.dumps({
                "dns": {"hosts": {"target.example.net": "127.0.0.1"}},
                "inbounds": [{"port": exit_port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": True}}],
                "outbounds": [{"protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}}],
            }))
            subprocess.run(
                [
                    "docker", "run", "-d", "--name", exit_name, "--network", "host",
                    "--mount", f"type=bind,source={exit_cfg},target=/fixture.json,readonly",
                    "--entrypoint", "/bin/sh", "ghcr.io/mhsanaei/3x-ui:latest", "-ec",
                    'set -- /app/bin/xray-linux-*; exec "$1" run -config /fixture.json',
                ],
                check=True, capture_output=True,
            )
            self.addCleanup(lambda: subprocess.run(["docker", "rm", "-f", "-v", exit_name], capture_output=True))

            outbound_path = root / "exit.json"
            outbound_path.write_text(json.dumps({
                "tag": "exit-a",
                "protocol": "socks",
                "settings": {"servers": [{"address": "127.0.0.1", "port": exit_port}]},
            }))

            def pebble_caddy(cfg, *, staging_local_target=None):
                rendered = render_caddy(cfg, staging_local_target=staging_local_target)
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
                                {"action": "allow", "ip": ["127.0.0.1"], "port": "9443"}
                            ]
                            break
                    db.execute("UPDATE settings SET value=? WHERE key='xrayTemplateConfig'", (json.dumps(tpl),))
                return res

            config = validate_config({
                "role": "transit",
                "domain": domain,
                "email": "ops@example.org",
                "install_dir": str(transit_dir),
                "nftguard": {"enabled": False},
                "admin_username": "fixture",
                "admin_password": "fixture-password",
                "pinned_exits_enabled": False,
                "transit": {"outbound_files": [str(outbound_path)]},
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
                patch.object(setup, "configure_panel_tls", allow_loopback_freedom),
                patch.object(setup, "render_caddy", pebble_caddy),
                patch.object(setup, "docker", docker_with_pebble),
                patch.object(panel_tls, "docker", docker_with_pebble),
                patch.object(xray_inbounds, "docker", docker_with_pebble),
                patch.object(roles, "TRANSIT_PROBE_URL", f"http://127.0.0.1:{probe_http.server_port}/probe"),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                setup.install(config, port_plan(config), interactive=False)

            # A. Verify Pebble cert + TLS 1.3/X25519/H2 + /srv content on 127.0.0.1:9443.
            with patch.dict(os.environ, {"SSL_CERT_FILE": str(pebble_ca)}):
                verify_local_reality_target(domain, 9443, transit_dir / "www", timeout=15)
                # Negative TLS check: wrong SNI fails.
                with self.assertRaisesRegex(ValueError, "certificate/TLS check failed"):
                    verify_local_reality_target("wrong.example.org", 9443, transit_dir / "www", timeout=0)
            # Negative TLS check: untrusted CA fails when SSL_CERT_FILE is not Pebble CA.
            with patch.dict(os.environ, {"SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt"}):
                with self.assertRaisesRegex(ValueError, "certificate/TLS check failed"):
                    verify_local_reality_target(domain, 9443, transit_dir / "www", timeout=0)

            # B. Port 80 redirects to https://{host}{uri} WITHOUT leaking :9443.
            conn80 = http.client.HTTPConnection("127.0.0.1", 80, timeout=3)
            conn80.request("GET", "/assets/style.css", headers={"Host": domain})
            resp80 = conn80.getresponse()
            self.assertEqual(resp80.status, 308)
            self.assertEqual(resp80.getheader("Location"), f"https://{domain}/assets/style.css")
            conn80.close()

            # C. Public HTTPS on :443 goes through Caddy L4 -> Xray TCP REALITY -> 127.0.0.1:9443 -> /srv.
            ctx = ssl.create_default_context(cafile=str(pebble_ca))
            with socket.create_connection(("127.0.0.1", 443), timeout=3) as raw_sock, ctx.wrap_socket(raw_sock, server_hostname=domain) as tls_sock:
                tls_sock.sendall(f"GET / HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n".encode())
                resp443 = http.client.HTTPResponse(tls_sock)
                resp443.begin()
                self.assertEqual(resp443.status, 200)
                self.assertEqual(resp443.read(), (transit_dir / "www" / "index.html").read_bytes())

            # D. Verify Xray clients work on BOTH AUTO (:443) and AUTO FAILBACK (:8443) with SNI=ru1.example.org.
            with closing(sqlite3.connect(transit_dir / "db/x-ui.db")) as db:
                db_settings = dict(db.execute("SELECT key, value FROM settings"))
                web_base = db_settings["webBasePath"]
                sub_path = db_settings["subPath"]
            with patch.dict(os.environ, {"SSL_CERT_FILE": str(pebble_ca)}):
                api = PanelAPI(panel_domain, 443, web_base)
                api.login("fixture", "fixture-password")
                client_change = prepare_client(api, config, "e2e-user", ["all"])
                client_change.apply(api)
                inbound_settings = api.call("panel/api/inbounds/list", sensitive=True)[0]["settings"]
                if isinstance(inbound_settings, str):
                    inbound_settings = json.loads(inbound_settings)
                sub_id = inbound_settings["clients"][0]["subId"]

                # Fetch VLESS subscription and check no 127.0.0.1 / 9443 / target leaks.
                with socket.create_connection(("127.0.0.1", 443), timeout=3) as s, ctx.wrap_socket(s, server_hostname=sub_domain) as ts:
                    ts.sendall(f"GET {sub_path}{sub_id} HTTP/1.1\r\nHost: {sub_domain}\r\nConnection: close\r\n\r\n".encode())
                    r = http.client.HTTPResponse(ts)
                    r.begin()
                    self.assertEqual(r.status, 200)
                    raw_sub = base64.b64decode(r.read()).decode("utf-8")
                links = [line.strip() for line in raw_sub.splitlines() if line.strip()]
                self.assertEqual(len(links), 2)
                client_cfg = {"inbounds": [], "outbounds": [], "routing": {"rules": []}}
                socks_ports = []
                for idx, link in enumerate(links):
                    self.assertIn(f"sni={domain}", link)
                    self.assertNotIn("127.0.0.1", link)
                    self.assertNotIn("9443", link)
                    ob = vless_outbound(link)
                    ob["settings"]["vnext"][0]["address"] = "127.0.0.1"
                    sp = _free_port()
                    socks_ports.append(sp)
                    client_cfg["inbounds"].append({
                        "tag": f"in-{idx}", "listen": "127.0.0.1", "port": sp,
                        "protocol": "socks", "settings": {"auth": "noauth"},
                    })
                    client_cfg["outbounds"].append(ob | {"tag": f"out-{idx}"})
                    client_cfg["routing"]["rules"].append({
                        "type": "field", "inboundTag": [f"in-{idx}"], "outboundTag": f"out-{idx}",
                    })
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
                    check=True, capture_output=True,
                )
                self.addCleanup(lambda: subprocess.run(["docker", "rm", "-f", client_name], capture_output=True))
                time.sleep(1.5)
                for sp in socks_ports:
                    with socket.create_connection(("127.0.0.1", sp), timeout=5) as sc:
                        sc.sendall(b"\x05\x01\x00")
                        self.assertEqual(sc.recv(2), b"\x05\x00")
                        req = (
                            b"\x05\x01\x00\x03"
                            + bytes([len(b"target.example.net")])
                            + b"target.example.net"
                            + target_http.server_port.to_bytes(2, "big")
                        )
                        sc.sendall(req)
                        self.assertEqual(sc.recv(10)[:2], b"\x05\x00")
                        sc.sendall(b"GET / HTTP/1.1\r\nHost: target.example.net\r\nConnection: close\r\n\r\n")
                        body = b""
                        while chunk := sc.recv(4096):
                            body += chunk
                        self.assertIn(b"transit-e2e-ok", body)

            # E. Switch local -> external via reconfigure (with external TLS 1.3+X25519+H2 fixture).
            ext_port = _free_port()
            ext_crt = root / "ext.crt"
            ext_key = root / "ext.key"
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-days", "1", "-keyout", str(ext_key), "-out", str(ext_crt),
                    "-subj", "/CN=ext.example.net", "-addext", "subjectAltName=DNS:ext.example.net",
                ],
                check=True, capture_output=True,
            )
            ext_caddy = root / "ext-caddy.Caddyfile"
            ext_caddy.write_text(
                f"{{\n\tadmin off\n\tauto_https off\n\tservers 127.0.0.1:{ext_port} {{\n\t\tprotocols h1 h2\n\t}}\n}}\n"
                f"https://ext.example.net:{ext_port} {{\n\tbind 127.0.0.1\n\ttls {ext_crt} {ext_key}\n\trespond \"ext-ok\" 200\n}}\n"
            )
            subprocess.run(
                [
                    "docker", "run", "-d", "--name", ext_target_name, "--network", "host",
                    "-v", f"{root}:{root}:ro",
                    "setup-3x-ui-caddy:2.11.7-l4",
                    "caddy", "run", "--config", str(ext_caddy), "--adapter", "caddyfile",
                ],
                check=True, capture_output=True,
            )
            self.addCleanup(lambda: subprocess.run(["docker", "rm", "-f", ext_target_name], capture_output=True))
            time.sleep(1)

            ext_ca_bundle = root / "combined-ca.crt"
            ext_ca_bundle.write_bytes(pebble_ca.read_bytes() + b"\n" + ext_crt.read_bytes())
            ext_config = validate_config({
                "role": "transit",
                "domain": domain,
                "email": "ops@example.org",
                "install_dir": str(transit_dir),
                "nftguard": {"enabled": False},
                "reality_sni_mode": "external",
                "reality_sni": ["ext.example.net"],
                "reality_target": f"ext.example.net:{ext_port}",
                "pinned_exits_enabled": False,
                "transit": {"outbound_files": [str(outbound_path)]},
            })
            saved_current = read_config(transit_dir / "config.yml", False, installed=True)

            with (
                patch.dict(os.environ, {"SSL_CERT_FILE": str(ext_ca_bundle)}),
                patch.object(reconfigure, "check_dns"),
                patch.object(reconfigure, "tcp_listeners", return_value=[]),
                patch.object(reconfigure, "render_caddy", pebble_caddy),
                patch.object(reconfigure, "check_external_target_loop"),
                patch("setup3ui.deploy.reconfigure.probe") as mock_probe,
                patch.object(roles, "TRANSIT_PROBE_URL", f"http://127.0.0.1:{probe_http.server_port}/probe"),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                from setup3ui.host.reality import Probe
                mock_probe.return_value = Probe("ext.example.net", 5)
                reconfigure.apply_config(
                    transit_dir, saved_current, ext_config,
                    {"admin_username": "fixture", "admin_password": "fixture-password"},
                    interactive=False,
                )

            # Local listener 9443 is gone, public :443 serves /srv directly from Caddy.
            with self.assertRaises(ConnectionRefusedError):
                socket.create_connection(("127.0.0.1", 9443), timeout=1).close()
            with socket.create_connection(("127.0.0.1", 443), timeout=3) as raw_sock, ctx.wrap_socket(raw_sock, server_hostname=domain) as tls_sock:
                tls_sock.sendall(f"GET / HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n".encode())
                resp443 = http.client.HTTPResponse(tls_sock)
                resp443.begin()
                self.assertEqual(resp443.status, 200)
                self.assertEqual(resp443.read(), (transit_dir / "www" / "index.html").read_bytes())

            # F. Switch back external -> local (two-phase staging + idempotent re-run).
            with (
                patch.dict(os.environ, {"SSL_CERT_FILE": str(pebble_ca)}),
                patch.object(reconfigure, "check_dns"),
                patch.object(reconfigure, "tcp_listeners", return_value=[]),
                patch.object(reconfigure, "render_caddy", pebble_caddy),
                patch.object(roles, "TRANSIT_PROBE_URL", f"http://127.0.0.1:{probe_http.server_port}/probe"),
                contextlib.redirect_stdout(io.StringIO()) as out,
            ):
                reconfigure.apply_config(
                    transit_dir, ext_config, config,
                    {"admin_username": "fixture", "admin_password": "fixture-password"},
                    interactive=False,
                )
                reconfigure.apply_config(
                    transit_dir, config, config,
                    {"admin_username": "fixture", "admin_password": "fixture-password"},
                    interactive=False,
                )
            self.assertIn("Settings already match.", out.getvalue())
