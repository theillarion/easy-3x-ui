"""Integration test for F-011: transit cdn add -> routeTest + Caddy headers -> node sync -> cdn remove."""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from collections.abc import Mapping
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

import yaml

from setup3ui import cli
from setup3ui.config import port_plan, read_config, validate_config
from setup3ui.deploy import install, lifecycle, reconfigure
from setup3ui.deploy import managed as managed_mod
from setup3ui.deploy.managed import compose
from setup3ui.panel import roles
from setup3ui.panel.nodes import NODES
from setup3ui.panel.restore import settings
from tests.integration import test_pinned_exits_runtime as pinned_runtime
from tests.integration.test_transit_local_target import _free_port


def _https_get_local(
    host: str,
    port: int,
    path: str,
    *,
    cafile: Path,
    extra_headers: Mapping[str, str] | None = None,
    timeout: float = 20.0,
) -> tuple[int, dict[str, str]]:
    """Perform an HTTPS GET against 127.0.0.1:port with SNI/Host ``host`` until Caddy cert is ready."""
    ctx = ssl.create_default_context(cafile=str(cafile))
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    header_lines = "".join(f"{name}: {val}\r\n" for name, val in (extra_headers or {}).items())
    request = f"GET {path} HTTP/1.1\r\nHost: {host}\r\n{header_lines}Connection: close\r\n\r\n".encode("ascii")
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=3) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                    tls_sock.sendall(request)
                    chunks: list[bytes] = []
                    while data := tls_sock.recv(4096):
                        chunks.append(data)
            raw_response = b"".join(chunks).split(b"\r\n\r\n", 1)[0].decode("latin-1")
            lines = raw_response.split("\r\n")
            status = int(lines[0].split(" ", 2)[1])
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    key, val = line.split(":", 1)
                    headers[key.strip().casefold()] = val.strip()
            return status, headers
        except (OSError, ssl.SSLError, ValueError, IndexError) as exc:
            last_error = exc
            time.sleep(0.3)
    raise AssertionError(f"HTTPS request to {host}:{port}{path} did not succeed: {last_error}")


class CdnRuntimeIntegrationTests(TestCase):
    def test_transit_cdn_add_node_sync_and_remove_end_to_end(self) -> None:
        temp_ctx = tempfile.TemporaryDirectory(prefix="3xui-cdn-e2e-")
        self.addCleanup(temp_ctx.cleanup)
        root = Path(temp_ctx.name).resolve()
        root.chmod(0o755)

        pebble_helper = pinned_runtime.PinnedExitsIntegrationTests()
        pebble_helper._cleanups = []
        self.addCleanup(lambda: [fn() for fn in reversed(pebble_helper._cleanups)])
        pebble_helper.addCleanup = lambda func, *a, **kw: pebble_helper._cleanups.append(lambda: func(*a, **kw))
        pebble_crt, pebble_ca = pebble_helper._pebble_env(root)

        class ProbeHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(204)
                self.end_headers()

            def log_message(self, *_args) -> None:
                pass

        probe_srv = ThreadingHTTPServer(("127.0.0.1", 0), ProbeHandler)
        threading.Thread(target=probe_srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (probe_srv.shutdown(), probe_srv.server_close()))

        exit_port = _free_port()
        socks_name, socks_cfg = pinned_runtime._start_xray_socks_exit(
            f"cdn-socks-{root.name}",
            exit_port,
            {"target.example.net": "127.0.0.1"},
        )
        self.addCleanup(
            lambda: (subprocess.run(["docker", "rm", "-f", "-v", socks_name], capture_output=True), socks_cfg.unlink(missing_ok=True))
        )

        outbound_file = root / "exit-a.json"
        outbound_file.write_text(
            json.dumps({"tag": "exit-a", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": exit_port}]}}),
            encoding="utf-8",
        )
        routing_file = root / "transit-routing.json"
        routing_file.write_text(
            json.dumps({
                "domainStrategy": "IPOnDemand",
                "rules": [{"type": "field", "domain": ["domain:target.example.net"], "outboundTag": "exit-a"}],
            }),
            encoding="utf-8",
        )
        dns_file = root / "transit-dns.json"
        dns_file.write_text(json.dumps({"servers": ["1.1.1.1"]}), encoding="utf-8")

        transit_dir = root / "transit"
        panel_dir = root / "panel"
        domain = "ru1.example.org"
        origin_host = f"node.{domain}"
        panel_domain_central = "master.central.example.org"
        sub_domain_central = "gateway.central.example.org"

        # Self-signed cert for the central certbot panel; combine with Pebble CA in SSL_CERT_FILE.
        central_crt = root / "central.crt"
        central_key = root / "central.key"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-keyout", str(central_key), "-out", str(central_crt),
                "-subj", f"/CN={panel_domain_central}",
                "-addext", f"subjectAltName=DNS:{panel_domain_central},DNS:{sub_domain_central}",
            ],
            check=True,
            capture_output=True,
        )
        combined_ca = root / "combined-ca.pem"
        combined_ca.write_bytes(pebble_ca.read_bytes() + b"\n" + central_crt.read_bytes())

        local_target_port = _free_port()
        transit_panel_port = _free_port()
        transit_sub_port = _free_port()
        pebble_caddy, _, allow_loopback = pebble_helper._pebble_wrappers(
            pebble_crt, transit_dir, [local_target_port]
        )

        def docker_with_pebble(
            *argv: str,
            capture: bool = False,
            input_text: str | None = None,
            timeout: float | None = None,
        ) -> subprocess.CompletedProcess[str]:
            args = list(argv)
            if args and args[0] == "compose":
                fidx = args.index("-f") + 1
                cfile = Path(args[fidx])
                doc = yaml.safe_load(cfile.read_text(encoding="utf-8"))
                if "caddy" in doc.get("services", {}):
                    doc["services"]["caddy"]["volumes"].append(f"{pebble_crt}:/pebble/pebble.crt:ro")
                test_cfile = cfile.with_name("compose-pebble.yml")
                test_cfile.write_text(yaml.safe_dump(doc), encoding="utf-8")
                args[fidx] = str(test_cfile)
            return subprocess.run(
                ["docker", *args],
                check=True,
                text=True,
                capture_output=capture,
                input=input_text,
                timeout=timeout,
            )

        self.addCleanup(
            lambda: (transit_dir / "compose.yml").is_file() and compose(transit_dir, "down", "--remove-orphans")
        )
        self.addCleanup(
            lambda: (panel_dir / "compose.yml").is_file() and compose(panel_dir, "down", "--remove-orphans")
        )

        base_resolve = socket.getaddrinfo
        self.enterContext(
            patch.object(
                socket,
                "getaddrinfo",
                side_effect=lambda h, *a, **kw: base_resolve(
                    "127.0.0.1" if isinstance(h, str) and h.endswith(".example.org") else h, *a, **kw
                ),
            )
        )
        self.enterContext(patch.dict(os.environ, {"SSL_CERT_FILE": str(combined_ca)}))
        self.enterContext(patch("setup3ui.panel.inbounds.country_flag", return_value="🇪🇺"))
        for target_mod in (install, reconfigure):
            self.enterContext(patch.object(target_mod, "check_dns"))
            self.enterContext(patch.object(target_mod, "check_external_target_loop"))
            self.enterContext(patch.object(target_mod, "render_caddy", pebble_caddy))
        self.enterContext(patch.object(reconfigure, "tcp_listeners", return_value=[]))
        self.enterContext(patch.object(install, "prepare_docker"))
        self.enterContext(patch.object(install, "check_host"))
        self.enterContext(patch.object(install, "grant_installation_access"))
        self.enterContext(patch.object(install, "install_renewal_timer"))
        self.enterContext(patch.object(install, "discover_panels", return_value=[]))
        self.enterContext(patch.object(install, "configure_panel_tls", allow_loopback))
        for docker_mod in (
            "setup3ui.host.docker.docker",
            "setup3ui.deploy.managed.docker",
            "setup3ui.deploy.caddy.docker",
            "setup3ui.deploy.install.docker",
            "setup3ui.panel.bootstrap.docker",
            "setup3ui.panel.inbounds.docker",
            "setup3ui.panel.tls.docker",
        ):
            self.enterContext(patch(docker_mod, docker_with_pebble))
        self.enterContext(patch.object(roles, "TRANSIT_PROBE_URL", f"http://127.0.0.1:{probe_srv.server_port}/probe"))
        self.enterContext(patch("setup3ui.deploy.transit.POLL_INTERVAL", 0.2))

        transit_cfg = validate_config({
            "role": "transit",
            "domain": domain,
            "email": "ops@example.org",
            "install_dir": str(transit_dir),
            "panel_port": transit_panel_port,
            "subscription_port": transit_sub_port,
            "reality_local_target_port": local_target_port,
            "direct_xhttp_port": _free_port(),
            "pinned_exits_enabled": False,
            "nftguard": {"enabled": False},
            "admin_username": "fixture-transit",
            "admin_password": "fixture-transit-password",
            "routing_file": str(routing_file),
            "dns_file": str(dns_file),
            "transit": {"outbound_files": [str(outbound_file)]},
        })
        with redirect_stdout(StringIO()):
            install.install(transit_cfg, port_plan(transit_cfg), interactive=False)
        saved_transit = read_config(transit_dir / "config.yml", False, installed=True)
        tok_out = StringIO()
        with redirect_stdout(tok_out):
            lifecycle.rotate_token(transit_dir, saved_transit, "setup-3x-ui")
        transit_token = tok_out.getvalue().split("Node API token: ", 1)[1].strip()
        transit_path = settings(transit_dir / "db" / "x-ui.db")["webBasePath"]

        # 2. Install central role: panel (certbot) trusting Pebble CA on host network.
        def issue_central(*_a) -> None:
            cert_dir = panel_dir / "certs" / "live" / panel_domain_central
            cert_dir.mkdir(parents=True, exist_ok=True)
            (cert_dir / "fullchain.pem").write_bytes(central_crt.read_bytes())
            (cert_dir / "privkey.pem").write_bytes(central_key.read_bytes())

        base_render_compose = install.render_compose

        bridge_gw = (
            docker_with_pebble(
                "network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}", capture=True
            ).stdout.strip()
            or "172.17.0.1"
        )
        central_panel_port = _free_port()
        central_sub_port = _free_port()
        while central_sub_port == central_panel_port:
            central_sub_port = _free_port()

        def panel_compose(cfg):
            if cfg.get("role") != "panel":
                return base_render_compose(cfg)
            doc = yaml.safe_load(base_render_compose(cfg))
            doc["name"] = f"panel-{root.name}"
            svc = doc["services"]["panel"]
            svc.pop("network_mode", None)
            svc["ports"] = [
                f"127.0.0.1:{central_panel_port}:{central_panel_port}",
                f"127.0.0.1:{central_sub_port}:{central_sub_port}",
            ]
            svc["extra_hosts"] = [f"master.{domain}:{bridge_gw}"]
            svc["volumes"].append(f"{combined_ca}:/fixture-ca.pem:ro")
            svc["environment"]["SSL_CERT_FILE"] = "/fixture-ca.pem"
            return yaml.safe_dump(doc, sort_keys=False)

        def panel_docker(*argv: str, **kwargs):
            args = [
                f"label=com.docker.compose.project=panel-{root.name}"
                if arg == "label=com.docker.compose.project=3x-ui"
                else arg
                for arg in argv
            ]
            return docker_with_pebble(*args, **kwargs)
        panel_cfg = validate_config({
            "role": "panel",
            "https": "certbot",
            "domain": "central.example.org",
            "email": "ops@example.org",
            "install_dir": str(panel_dir),
            "panel_port": central_panel_port,
            "subscription_port": central_sub_port,
            "nftguard": {"enabled": False},
            "admin_username": "fixture-panel",
            "admin_password": "fixture-panel-password",
        })
        with (
            patch.object(install, "issue_certificate", issue_central),
            patch.object(install, "render_compose", panel_compose),
            patch.object(install, "docker", panel_docker),
            redirect_stdout(StringIO()),
        ):
            install.install(panel_cfg, port_plan(panel_cfg), interactive=False)

        token_file = root / "ru1.token"
        token_file.write_text(f"{transit_token}\n", encoding="utf-8")
        token_file.chmod(0o600)

        with (
            patch.object(managed_mod, "operation_lock", lambda: contextlib.nullcontext()),
            patch.object(managed_mod, "managed_directory", return_value=panel_dir),
            redirect_stdout(StringIO()),
        ):
            cli.main([
                "node", "add",
                "--name", "RU1",
                "--url", f"https://master.{domain}:443{transit_path}",
                "--token-file", str(token_file),
                "--inbound", "all",
                "--allow-private-address",
                "--install-dir", str(panel_dir),
                "--non-interactive",
            ])

        # 3. Add two CDN backends (timeweb + selectel) on live transit via CLI without --config.
        with (
            patch.object(managed_mod, "operation_lock", lambda: contextlib.nullcontext()),
            patch.object(managed_mod, "managed_directory", return_value=transit_dir),
            redirect_stdout(StringIO()),
        ):
            cli.main([
                "cdn", "add",
                "--provider", "timeweb",
                "--edge", "tw.example.org",
                "--path", "/media/hls/tw01/index.m3u8",
                "--install-dir", str(transit_dir),
                "--non-interactive",
            ])
            cli.main([
                "cdn", "add",
                "--provider", "selectel",
                "--edge", "sel.example.org",
                "--path", "/media/hls/sel01/index.m3u8",
                "--install-dir", str(transit_dir),
                "--non-interactive",
            ])

        list_out = StringIO()
        with (
            patch.object(managed_mod, "operation_lock", lambda: contextlib.nullcontext()),
            patch.object(managed_mod, "managed_directory", return_value=transit_dir),
            redirect_stdout(list_out),
        ):
            cli.main(["cdn", "list", "--install-dir", str(transit_dir), "--json"])
        listed = json.loads(list_out.getvalue())
        self.assertEqual([item["port"] for item in listed], [8080, 8081])
        self.assertEqual([item["remark"] for item in listed], ["🇪🇺 AUTO MOBILE 📱 (Timeweb)", "🇪🇺 AUTO MOBILE 📱 (Selectel)"])

        # 4. Verify live Caddy anti-cache headers on CDN path and clean decoy site at root.
        _, cdn_headers = _https_get_local(origin_host, 443, "/media/hls/tw01/index.m3u8", cafile=pebble_ca)
        self.assertEqual(cdn_headers.get("cache-control"), "no-store, no-cache")
        self.assertEqual(cdn_headers.get("cdn-cache-control"), "no-store")
        self.assertEqual(cdn_headers.get("x-accel-buffering"), "no")

        large_header_status, _ = _https_get_local(
            origin_host,
            443,
            "/media/hls/tw01/index.m3u8/00000000-0000-0000-0000-000000000001/0",
            cafile=pebble_ca,
            extra_headers={"X-Cache-Data": "A" * 24576},
        )
        self.assertNotEqual(large_header_status, 431)
        self.assertIn(large_header_status, {400, 404})

        site_status, site_headers = _https_get_local(origin_host, 443, "/", cafile=pebble_ca)
        self.assertEqual(site_status, 200)
        self.assertNotIn("cdn-cache-control", site_headers)

        # Verify Xray routeTest sends both CDN inbounds into AUTO proxy.
        transit_api = reconfigure._login(transit_dir, read_config(transit_dir / "config.yml", False, installed=True), {}, interactive=False)
        for tag in ("in-8080-xhttp-cdn-timeweb", "in-8081-xhttp-cdn-selectel"):
            route = transit_api.call(
                "panel/api/xray/routeTest",
                {"ip": "1.1.1.1", "inboundTag": tag, "port": 443, "network": "tcp"},
                form=True,
                sensitive=True,
            )
            self.assertEqual(route.get("outboundTag"), "exit-a")

        # 5. Run node sync on live central panel and confirm CDN externalProxy values are preserved.
        with (
            patch.object(managed_mod, "operation_lock", lambda: contextlib.nullcontext()),
            patch.object(managed_mod, "managed_directory", return_value=panel_dir),
            redirect_stdout(StringIO()),
        ):
            cli.main(["node", "sync", "--install-dir", str(panel_dir), "--non-interactive"])

        saved_panel = read_config(panel_dir / "config.yml", False, installed=True)
        panel_api = reconfigure._login(panel_dir, saved_panel, {}, interactive=False)
        ru1_row = next(r for r in panel_api.call(f"{NODES}/list") if not r.get("transitive") and r["name"] == "RU1")
        deadline = time.monotonic() + 40
        adopted_cdn = []
        while time.monotonic() < deadline:
            adopted = [e for e in panel_api.call("panel/api/inbounds/list", sensitive=True) if e.get("nodeId") == ru1_row["id"]]
            adopted_cdn = [e for e in adopted if e.get("port") in {8080, 8081}]
            if len(adopted_cdn) == 2:
                break
            time.sleep(0.5)
        self.assertEqual(len(adopted_cdn), 2)
        for row, expected_edge in (
            (next(e for e in adopted_cdn if e["port"] == 8080), "tw.example.org"),
            (next(e for e in adopted_cdn if e["port"] == 8081), "sel.example.org"),
        ):
            stream = json.loads(row["streamSettings"]) if isinstance(row["streamSettings"], str) else row["streamSettings"]
            self.assertEqual(stream["network"], "xhttp")
            self.assertEqual(stream["security"], "none")
            self.assertEqual(stream["externalProxy"][0]["dest"], expected_edge)
            self.assertEqual(stream["externalProxy"][0]["port"], 443)
            self.assertEqual(stream["externalProxy"][0]["forceTls"], "tls")
            hosts = panel_api.call(f"panel/api/hosts/byInbound/{row['id']}", sensitive=True) or []
            if hosts:
                self.assertEqual(hosts[0]["hosts"], [f"{expected_edge}:443"])
                self.assertEqual(hosts[0]["port"], 443)
                self.assertEqual(hosts[0]["security"], "tls")
                self.assertEqual(hosts[0]["remark"], expected_edge.split(".", 1)[0])

        # 6. Remove both CDNs cleanly via CLI and confirm final state.
        with (
            patch.object(managed_mod, "operation_lock", lambda: contextlib.nullcontext()),
            patch.object(managed_mod, "managed_directory", return_value=transit_dir),
            redirect_stdout(StringIO()),
        ):
            cli.main([
                "cdn", "remove", "--edge", "tw.example.org", "--yes",
                "--install-dir", str(transit_dir), "--non-interactive",
            ])
        after_first_rm = read_config(transit_dir / "config.yml", False, installed=True)
        self.assertEqual([item["edge"] for item in after_first_rm["cdn"]], ["sel.example.org"])
        self.assertIn("/media/hls/sel01/index.m3u8", (transit_dir / "caddy-config" / "Caddyfile").read_text(encoding="utf-8"))

        with (
            patch.object(managed_mod, "operation_lock", lambda: contextlib.nullcontext()),
            patch.object(managed_mod, "managed_directory", return_value=transit_dir),
            redirect_stdout(StringIO()),
        ):
            cli.main([
                "cdn", "remove", "--port", "8081", "--yes",
                "--install-dir", str(transit_dir), "--non-interactive",
            ])
        after_second_rm = read_config(transit_dir / "config.yml", False, installed=True)
        self.assertEqual(after_second_rm["cdn"], [])
        self.assertNotIn(origin_host, (transit_dir / "caddy-config" / "Caddyfile").read_text(encoding="utf-8"))
        lifecycle._panel_health(transit_dir, after_second_rm)
