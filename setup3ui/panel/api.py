"""Call the local 3x-ui API using an authenticated session."""

import http.client
import json
import socket
import ssl
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import urlencode


class PanelResponseUnavailable(ValueError):
    """The panel did not return a response that establishes the request outcome."""


class _LoopbackHTTPS(http.client.HTTPSConnection):
    def __init__(self, domain: str, port: int, *, timeout: float = 10.0) -> None:
        self.tls_context = ssl.create_default_context()
        self.request_timeout = timeout
        super().__init__(domain, port, context=self.tls_context, timeout=timeout)

    def connect(self) -> None:
        self.sock = socket.create_connection(("127.0.0.1", self.port), timeout=self.request_timeout)
        try:
            self.sock = self.tls_context.wrap_socket(self.sock, server_hostname=self.host)
        except OSError:
            self.sock.close()
            raise


class PanelAPI:
    def __init__(self, domain: str, port: int, path: str) -> None:
        self.domain = domain
        self.port = port
        self.connection = _LoopbackHTTPS(domain, port)
        self.path = path
        self.cookies: SimpleCookie = SimpleCookie()
        self.headers = {"Accept": "application/json", "X-Requested-With": "XMLHttpRequest"}

    def call(
        self, endpoint: str, body: dict[str, Any] | None = None, *,
        form: bool = False, sensitive: bool = False, write: bool = False, timeout: float | None = None,
    ) -> object:
        headers = self.headers.copy()
        if self.cookies:
            headers["Cookie"] = "; ".join(cookie.OutputString(attrs=[]) for cookie in self.cookies.values())
        data: bytes | None = None
        if body is not None:
            if form:
                data = urlencode(body).encode()
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            else:
                data = json.dumps(body).encode()
                headers["Content-Type"] = "application/json"
        connection = (
            _LoopbackHTTPS(self.domain, self.port, timeout=timeout)
            if timeout is not None
            else self.connection
        )
        try:
            connection.request("GET" if body is None else "POST", self.path + endpoint, data, headers)
            response = connection.getresponse()
            with response:
                result = response.read()
                if response.status != 200:
                    if write and body is not None and response.status >= 500:
                        try:
                            failure = json.loads(result)
                        except (ValueError, RecursionError):
                            failure = None
                        if not isinstance(failure, dict) or failure.get("success") is not False:
                            raise PanelResponseUnavailable(f"3x-ui API {endpoint} returned HTTP {response.status}.")
                    raise ValueError(f"3x-ui API {endpoint} returned HTTP {response.status}.")
                for key, value in response.getheaders():
                    if key.lower() == "set-cookie":
                        self.cookies.load(value)
            try:
                message = json.loads(result)
            except UnicodeDecodeError:
                if write and body is not None:
                    raise PanelResponseUnavailable(f"Could not decode the 3x-ui response for {endpoint}.") from None
                raise
            if write and body is not None and (not isinstance(message, dict) or type(message.get("success")) is not bool):
                raise PanelResponseUnavailable(f"3x-ui returned an invalid write response for {endpoint}.")
            if not isinstance(message, dict) or message.get("success") is not True:
                if sensitive:
                    raise ValueError(f"3x-ui rejected {endpoint}.")
                detail = message.get("msg", "unknown error") if isinstance(message, dict) else "unknown error"
                raise ValueError(f"3x-ui rejected {endpoint}: {detail}")
            return message.get("obj")
        except (OSError, http.client.HTTPException, json.JSONDecodeError, RecursionError):
            # An unreadable reply leaves an already sent write undecided; callers read the state back.
            raise PanelResponseUnavailable(f"Could not read the 3x-ui response for {endpoint}.") from None
        finally:
            connection.close()

    def use_token(self, token: str) -> None:
        """Authenticate subsequent requests with an ephemeral Bearer API token."""
        self.headers["Authorization"] = f"Bearer {token}"

    def login(self, username: str, password: str, two_factor: str = "") -> None:
        self._csrf()
        self.call("login", {"username": username, "password": password, "twoFactorCode": two_factor})
        self._csrf()

    def needs_two_factor(self) -> bool:
        self._csrf()
        return self.call("getTwoFactorEnable", {}) is True

    def _csrf(self) -> None:
        token = self.call("csrf-token")
        if not isinstance(token, str):
            raise ValueError("3x-ui did not return a CSRF token.")
        self.headers["X-CSRF-Token"] = token
