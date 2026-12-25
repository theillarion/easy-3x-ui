"""Check diagnostic parsing and failure handling with test-only input."""

import base64
import json
from contextlib import redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import urlencode

from setup3ui.diagnostics import connections
from setup3ui.panel.vless import vless_outbound


class DiagnosticTests(TestCase):
    link = "vless://test-id@example.org:443"

    def test_reality_fingerprint(self) -> None:
        link = self.link + "?security=reality&pbk=key&sni=example.org"
        for suffix, expected in (("", "firefox"), ("&fp=", "firefox"), ("&fp=chrome", "chrome")):
            with self.subTest(suffix=suffix):
                stream = vless_outbound(link + suffix)["streamSettings"]
                self.assertEqual(stream["realitySettings"]["fingerprint"], expected)
        tls = vless_outbound(self.link + "?security=tls")["streamSettings"]
        self.assertEqual(tls["tlsSettings"]["fingerprint"], "chrome")

    def test_subscription_parses_base64_and_deduplicates(self) -> None:
        text = f"{self.link}\n\n{self.link}\nvmess://unsupported\n"
        encoded = base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")
        for value in (text, encoded):
            with self.subTest(value=value):
                self.assertEqual(connections._links(value), ([self.link], 1))
        with self.assertRaisesRegex(ValueError, "Could not read"):
            connections._links("a")

    def test_transport_settings(self) -> None:
        cases = (
            (
                {
                    "type": "tcp",
                    "security": "reality",
                    "pbk": "test-key",
                    "sni": "example.org",
                    "sid": "abcd",
                },
                "realitySettings",
                {
                    "serverName": "example.org",
                    "password": "test-key",
                    "shortId": "abcd",
                },
            ),
            (
                {
                    "type": "xhttp",
                    "path": "/test",
                    "mode": "packet-up",
                    "extra": '{"test": true}',
                },
                "xhttpSettings",
                {"path": "/test", "mode": "packet-up", "extra": {"test": True}},
            ),
            ({"type": "ws", "path": "/ws"}, "wsSettings", {"path": "/ws", "host": ""}),
            (
                {"type": "grpc", "serviceName": "service", "mode": "multi"},
                "grpcSettings",
                {"serviceName": "service", "multiMode": True},
            ),
            (
                {"type": "raw", "security": "tls", "alpn": "h2,http/1.1"},
                "tlsSettings",
                {"alpn": ["h2", "http/1.1"], "serverName": "example.org"},
            ),
        )
        for params, field, expected in cases:
            with self.subTest(params=params):
                result = connections._outbound(f"{self.link}?{urlencode(params)}")
                self.assertEqual(result["streamSettings"]["network"], params["type"])
                for name, value in expected.items():
                    self.assertEqual(result["streamSettings"][field][name], value)
        with_flow = connections._outbound(f"{self.link}?flow=xtls-rprx-vision")
        self.assertEqual(with_flow["settings"]["flow"], "xtls-rprx-vision")
        self.assertEqual(with_flow["settings"]["address"], "example.org")
        self.assertEqual(with_flow["settings"]["port"], 443)
        self.assertNotIn("vnext", with_flow["settings"])

    def test_normalize_outbound_flattens_legacy_servers_and_mux(self) -> None:
        from setup3ui.panel.vless import normalize_outbound

        legacy_vless = {
            "tag": "transit-en1",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "en1.example.org",
                    "port": 443,
                    "users": [{"id": "fixture-id", "encryption": "none", "flow": "xtls-rprx-vision"}],
                }]
            },
            "mux": {"enabled": True, "concurrency": 0, "xudpConcurrency": 4, "xudpProxyUDP443": "reject"},
        }
        flat = normalize_outbound(legacy_vless)
        self.assertEqual(flat["settings"], {
            "address": "en1.example.org",
            "port": 443,
            "id": "fixture-id",
            "encryption": "none",
            "flow": "xtls-rprx-vision",
            "multiplex": {"maxInnerConns": 8, "xudpMaxInnerConns": 4, "xudpProxyUDP443": "reject"},
        })
        self.assertNotIn("mux", flat)
        self.assertEqual(normalize_outbound(flat), flat)

        legacy_ss = {
            "protocol": "shadowsocks",
            "settings": {"servers": [{"address": "ss.example.org", "port": 8388, "password": "pw", "method": "aes-128-gcm"}]},
            "mux": {"enabled": True, "concurrency": 4},
        }
        flat_ss = normalize_outbound(legacy_ss)
        self.assertEqual(flat_ss["settings"], {"address": "ss.example.org", "port": 8388, "password": "pw", "method": "aes-128-gcm"})
        self.assertNotIn("mux", flat_ss)

    def test_invalid_transport_links(self) -> None:
        for link, error in (
            ("vless://test@example.org:x", "Invalid server address"),
            ("vless://example.org:443", "Missing server, port or client ID"),
            (self.link + "?type=other", "Unsupported transport or TLS mode"),
            (self.link + "?security=other", "Unsupported transport or TLS mode"),
            (self.link + "?security=reality", "Missing REALITY public key or SNI"),
            (self.link + "?type=xhttp&extra=%5B%5D", "Invalid XHTTP extra settings"),
        ):
            with self.subTest(link=link), self.assertRaisesRegex(ValueError, error):
                connections._outbound(link)

    def test_probe_maps_status_and_uses_requested_proxy(self) -> None:
        url = "https://example.org/test"
        for exit_code, output, port, available, code in (
            (0, "302", None, True, 302),
            (0, "404", 8443, False, 404),
            (7, "000", None, False, None),
            (7, "", None, False, None),
            (7, "200", None, False, 200),
        ):
            with (
                self.subTest(output=output, exit_code=exit_code),
                patch.object(
                    connections.subprocess,
                    "run",
                    return_value=CompletedProcess([], exit_code, output),
                ),
            ):
                result = connections._probe(url, "test", port)
                self.assertEqual(result["available"], available)
                self.assertEqual(result["status"], code)
        with patch.object(
            connections.subprocess, "run", return_value=CompletedProcess([], 0, "200")
        ) as command:
            connections._probe(url, "test", 8443)
        self.assertIn("socks5h://127.0.0.1:8443", command.call_args.args[0])
        for invalid in ("http://example.org/", "https://", "https://user@example.org/"):
            with (
                self.subTest(invalid=invalid),
                self.assertRaisesRegex(ValueError, "must use HTTPS"),
            ):
                connections._probe(invalid, "test")

    def test_json_output_reports_unavailable_resources_and_bad_links(self) -> None:
        output = StringIO()
        with TemporaryDirectory() as directory:
            links = Path(directory) / "links.txt"
            links.write_text(
                self.link + "?type=unknown#label\nvmess://unsupported", encoding="utf-8"
            )
            with (
                patch.object(
                    connections.subprocess,
                    "run",
                    return_value=CompletedProcess([], 7, "000"),
                ),
                redirect_stdout(output),
            ):
                connections.test_connections(
                    None, links, ["https://example.org/"], "unused", True
                )
        report = json.loads(output.getvalue())
        self.assertFalse(report["checks"][0]["available"])
        self.assertEqual(report["unsupported_entries"], 1)
        self.assertEqual(
            report["errors"],
            [
                {
                    "connection": "1. label",
                    "error": "Could not run this VLESS connection.",
                }
            ],
        )
        self.assertNotIn("test-id", output.getvalue())

    def test_client_lifecycle_and_errors(self) -> None:
        class FakeSocket:
            def __init__(self, reply: bytes) -> None:
                self.reply = reply
                self.sent = b""

            def __enter__(self) -> "FakeSocket":
                return self

            def __exit__(self, *_args: object) -> None:
                pass

            def sendall(self, data: bytes) -> None:
                self.sent += data

            def recv(self, _size: int) -> bytes:
                return self.reply

        class FakeProc:
            def __init__(self, *, poll_seq=None, wait_timeout: bool = False) -> None:
                self.stdin = BytesIO()
                self.poll_seq = list(poll_seq or [None, None])
                self.wait_timeout = wait_timeout
                self.killed = False
                self.terminated = False

            def __enter__(self) -> "FakeProc":
                return self

            def __exit__(self, *_args: object) -> None:
                pass

            def poll(self):
                if len(self.poll_seq) > 1:
                    return self.poll_seq.pop(0)
                return self.poll_seq[0]

            def terminate(self) -> None:
                self.terminated = True

            def wait(self, timeout: int = 3) -> None:
                if self.wait_timeout:
                    raise connections.subprocess.TimeoutExpired("xray", timeout)

            def kill(self) -> None:
                self.killed = True

        # Normal handshake + TimeoutExpired on terminate->kill
        proc = FakeProc(wait_timeout=True)
        with (
            patch.object(connections.subprocess, "Popen", return_value=proc),
            patch.object(connections.socket, "create_connection", side_effect=[OSError("wait"), FakeSocket(b"\x05\x00")]),
            patch.object(connections.time, "sleep"),
        ):
            with connections._client("xray", {"protocol": "vless"}) as port:
                self.assertIsInstance(port, int)
        self.assertTrue(proc.terminated and proc.killed)

        # Early process exit
        with (
            patch.object(connections.subprocess, "Popen", return_value=FakeProc(poll_seq=[1])),
            self.assertRaisesRegex(ValueError, "could not start"),
        ):
            with connections._client("xray", {}):
                pass

        # Bad SOCKS5 reply
        with (
            patch.object(connections.subprocess, "Popen", return_value=FakeProc()),
            patch.object(connections.socket, "create_connection", return_value=FakeSocket(b"\x05\xff")),
            self.assertRaisesRegex(ValueError, "SOCKS proxy"),
        ):
            with connections._client("xray", {}):
                pass

        # Exhausted retries
        with (
            patch.object(connections.subprocess, "Popen", return_value=FakeProc()),
            patch.object(connections.socket, "create_connection", side_effect=OSError("down")),
            patch.object(connections.time, "sleep"),
            self.assertRaisesRegex(ValueError, "SOCKS proxy"),
        ):
            with connections._client("xray", {}):
                pass

    def test_select_and_test_connections_modes(self) -> None:
        links = [self.link + "#First", self.link + "?type=ws#Second"]
        self.assertEqual(connections._select(links, interactive=False)[0][0], "1. First")
        with patch("builtins.input", return_value="all"):
            self.assertEqual(len(connections._select(links, interactive=True)), 2)
        with patch("builtins.input", return_value="2, 1"):
            selected = connections._select(links, interactive=True)
            self.assertEqual([s[0] for s in selected], ["2. Second", "1. First"])
        with patch("builtins.input", return_value="99"), self.assertRaisesRegex(ValueError, "Invalid connection"):
            connections._select(links, interactive=True)

        cfg = {
            "https": "caddy",
            "panel_domain": "panel.example.org",
            "subscription_domain": "sub.example.org",
            "cdn": [{"origin": "origin.example.org", "edge": "edge.example.org"}],
        }
        output = StringIO()
        sub_body = f"{self.link}#One\nvmess://skip\n".encode()

        class FakeResp:
            def __init__(self, data: bytes) -> None:
                self.data = data

            def __enter__(self) -> "FakeResp":
                return self

            def __exit__(self, *_a: object) -> None:
                pass

            def read(self, _n: int) -> bytes:
                return self.data

        class FakeOpener:
            def __init__(self, data: bytes) -> None:
                self.data = data

            def open(self, _url: str, timeout: int = 15) -> FakeResp:
                return FakeResp(self.data)

        from contextlib import nullcontext
        with (
            patch.object(connections.os, "isatty", return_value=True),
            patch.object(connections.getpass, "getpass", return_value="https://sub.example.org/token"),
            patch.object(connections, "build_opener", return_value=FakeOpener(sub_body)),
            patch.object(connections.shutil, "which", return_value=None),
            patch("setup3ui.diagnostics.xray.download_xray", return_value="/tmp/xray") as dl,
            patch.object(connections, "_client", return_value=nullcontext(1080)),
            patch.object(connections, "_probe", side_effect=[
                {"connection": "panel", "resource": "https://panel.example.org/", "available": False, "status": 404, "latency_ms": 5},
                {"connection": "subscription", "resource": "https://sub.example.org/", "available": False, "status": None, "latency_ms": 5},
                {"connection": "edge", "resource": "https://edge.example.org/", "available": True, "status": 200, "latency_ms": 5},
                {"connection": "origin", "resource": "https://origin.example.org/", "available": True, "status": 200, "latency_ms": 5},
                {"connection": "direct", "resource": "https://example.org/", "available": True, "status": 200, "latency_ms": 10},
                {"connection": "1. One", "resource": "https://example.org/", "available": True, "status": 200, "latency_ms": 12},
            ]),
            redirect_stdout(output),
        ):
            connections.test_connections(cfg, None, ["https://example.org/"], "xray", False, download=True)
        dl.assert_called_once()
        text = output.getvalue()
        self.assertIn("panel | https://panel.example.org/ | available | HTTP 404", text)
        self.assertIn("subscription | https://sub.example.org/ | unavailable | no HTTPS response", text)
        self.assertIn("Skipped 1 unsupported subscription entries.", text)

        # Oversized & failed subscription download
        with (
            patch.object(connections.os, "isatty", return_value=True),
            patch.object(connections.getpass, "getpass", return_value="https://sub.example.org/big"),
            patch.object(connections, "build_opener", return_value=FakeOpener(b"x" * 2_000_001)),
            patch.object(connections, "_probe", return_value={"connection": "direct", "resource": "https://example.org/", "available": True, "status": 200, "latency_ms": 1}),
            self.assertRaisesRegex(ValueError, "Could not load the subscription"),
        ):
            connections.test_connections(None, None, ["https://example.org/"], "xray", False)
