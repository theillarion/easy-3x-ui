"""Check authentication and response handling at the panel API boundary."""

import http.client
import json
from unittest import TestCase
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs

from setup3ui.panel.api import PanelAPI, PanelResponseUnavailable, _LoopbackHTTPS


class PanelApiTests(TestCase):
    def setUp(self) -> None:
        connection = patch("setup3ui.panel.api._LoopbackHTTPS")
        self.connection = connection.start().return_value
        self.addCleanup(connection.stop)
        self.api = PanelAPI("master.example.org", 443, "/private/")

    def response(
        self, body: object, *, status: int = 200, cookie: str | None = None
    ) -> MagicMock:
        response = MagicMock(status=status)
        response.read.return_value = json.dumps(body).encode()
        response.getheaders.return_value = [("Set-Cookie", cookie)] if cookie else []
        return response

    def test_login_keeps_cookies_and_refreshes_csrf(self) -> None:
        self.connection.getresponse.side_effect = [
            self.response(
                {"success": True, "obj": "csrf-before"}, cookie="session=before; Secure"
            ),
            self.response({"success": True}, cookie="session=after; Secure"),
            self.response({"success": True, "obj": "csrf-after"}),
        ]
        self.api.login("fixture", "test-password", "123456")
        first, login, last = (
            call.args for call in self.connection.request.call_args_list
        )
        self.assertEqual(first[:3], ("GET", "/private/csrf-token", None))
        self.assertEqual(login[:2], ("POST", "/private/login"))
        self.assertEqual(
            json.loads(login[2]),
            {
                "username": "fixture",
                "password": "test-password",
                "twoFactorCode": "123456",
            },
        )
        self.assertEqual(login[3]["Cookie"], "session=before")
        self.assertEqual(login[3]["X-CSRF-Token"], "csrf-before")
        self.assertEqual(last[3]["Cookie"], "session=after")
        self.assertEqual(self.api.headers["X-CSRF-Token"], "csrf-after")
        self.assertEqual(self.connection.close.call_count, 3)

    def test_errors_close_connection(self) -> None:
        bad_json = self.response(None)
        bad_json.read.return_value = b"not JSON"
        cases = (
            (self.response({}, status=401), "returned HTTP 401"),
            (
                self.response({"success": False, "msg": "invalid token"}),
                "invalid token",
            ),
            (self.response([]), "unknown error"),
            (bad_json, "Could not read"),
        )
        for response, error in cases:
            with self.subTest(error=error):
                self.connection.reset_mock()
                self.connection.getresponse.return_value = response
                with self.assertRaisesRegex(ValueError, error):
                    self.api.call("panel/api/inbounds/list")
                self.connection.close.assert_called_once_with()
        self.connection.getresponse.side_effect = http.client.HTTPException(
            "connection closed"
        )
        with self.assertRaisesRegex(ValueError, "Could not read"):
            self.api.call("panel/api/inbounds/list")

    def test_invalid_csrf_does_not_send_credentials(self) -> None:
        self.connection.getresponse.return_value = self.response(
            {"success": True, "obj": None}
        )
        with self.assertRaisesRegex(ValueError, "did not return a CSRF token"):
            self.api.login("fixture", "test-password")
        self.assertEqual(self.connection.request.call_count, 1)

    def test_xray_form_and_sensitive_errors(self) -> None:
        self.connection.getresponse.return_value = self.response({"success": False, "msg": "fixture secret"})
        with self.assertRaisesRegex(ValueError, r"^3x-ui rejected panel/api/xray/update\.$"):
            self.api.call(
                "panel/api/xray/update", {"xraySetting": '{"dns":{}}', "outboundTestUrl": "https://example.org/?a=1"},
                form=True, sensitive=True,
            )
        _, _, body, headers = self.connection.request.call_args.args
        self.assertEqual(headers["Content-Type"], "application/x-www-form-urlencoded")
        self.assertEqual(parse_qs(body.decode()), {
            "xraySetting": ['{"dns":{}}'], "outboundTestUrl": ["https://example.org/?a=1"],
        })
        self.connection.getresponse.side_effect = TimeoutError("fixture secret")
        with self.assertRaisesRegex(PanelResponseUnavailable, r"Could not read the 3x-ui response"):
            self.api.call("panel/api/xray/update", {}, form=True, sensitive=True)


    def test_non_utf8_write_reply_is_ambiguous_and_structured_rejection_is_definite(self) -> None:
        invalid = self.response(None)
        invalid.read.return_value = b"\xff\xff"
        self.connection.getresponse.return_value = invalid
        with self.assertRaises(PanelResponseUnavailable):
            self.api.call("panel/api/xray/update", {}, write=True)
        self.connection.getresponse.return_value = self.response({"success": False}, status=502)
        with self.assertRaises(ValueError) as error:
            self.api.call("panel/api/xray/update", {}, write=True)
        self.assertNotIsInstance(error.exception, PanelResponseUnavailable)
        self.connection.getresponse.return_value = self.response({}, status=504)
        with self.assertRaises(ValueError) as error:
            self.api.call("panel/api/xray/")
        self.assertNotIsInstance(error.exception, PanelResponseUnavailable)

    def test_deeply_nested_reply_is_ambiguous_instead_of_escaping(self) -> None:
        nested = self.response(None)
        nested.read.return_value = b"[" * 200000 + b"]" * 200000
        self.connection.getresponse.return_value = nested
        # An escaped RecursionError would skip the readback and the rollback of an already sent write.
        with self.assertRaisesRegex(PanelResponseUnavailable, "Could not read the 3x-ui response"):
            self.api.call("panel/api/xray/update", {}, write=True)
        with self.assertRaises(PanelResponseUnavailable):
            self.api.call("panel/api/xray/")

    def test_use_token_sends_bearer_authorization_without_login(self) -> None:
        self.connection.getresponse.side_effect = [
            self.response({"success": True, "obj": []}),
            self.response({"success": True, "obj": {"ok": True}}),
        ]
        self.api.use_token("ephemeral-admin-token")
        self.api.call("panel/api/inbounds/list")
        self.api.call("panel/api/inbounds/add", {"port": 443}, write=True)
        get_call, post_call = (c.args for c in self.connection.request.call_args_list)
        self.assertEqual(get_call[0], "GET")
        self.assertEqual(get_call[3]["Authorization"], "Bearer ephemeral-admin-token")
        self.assertEqual(post_call[0], "POST")
        self.assertEqual(post_call[3]["Authorization"], "Bearer ephemeral-admin-token")



class PanelTlsConnectionTests(TestCase):
    def test_uses_loopback_and_keeps_domain_for_tls(self) -> None:
        with patch("setup3ui.panel.api.socket.create_connection") as connect:
            connection = _LoopbackHTTPS("master.example.org", 8443)
            with patch.object(connection.tls_context, "wrap_socket") as wrap:
                connection.connect()
            connect.assert_called_once_with(("127.0.0.1", 8443), timeout=10)
            wrap.assert_called_once_with(
                connect.return_value, server_hostname="master.example.org"
            )

    def test_closes_socket_on_tls_error(self) -> None:
        with patch("setup3ui.panel.api.socket.create_connection") as connect:
            connection = _LoopbackHTTPS("master.example.org", 443)
            with (
                patch.object(
                    connection.tls_context,
                    "wrap_socket",
                    side_effect=OSError("bad TLS"),
                ),
                self.assertRaisesRegex(OSError, "bad TLS"),
            ):
                connection.connect()
            connect.return_value.close.assert_called_once_with()
