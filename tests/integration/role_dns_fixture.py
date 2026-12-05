"""Provide real DNS-over-TCP servers reachable only inside the Docker test network."""

import json
import socket
import struct
import time
from pathlib import Path
from unittest import TestCase

from setup3ui.host.docker import docker

PROXY_DNS = "11.10.0.53"
DIRECT_DNS = "11.10.0.54"
PROXY_ANSWER = "1.1.1.1"
DIRECT_ANSWER = "77.88.8.8"
OVERLAP = "overlap.example.org"
DOMESTIC = "domestic.example.org"
OUTSIDE = "outside.example.org"

DNS_SERVER = """
import ipaddress
import socketserver
import struct
import sys
from pathlib import Path

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        frame = self.rfile.read(2)
        if len(frame) != 2:
            return
        data = self.rfile.read(struct.unpack("!H", frame)[0])
        offset = 12
        labels = []
        while data[offset]:
            size = data[offset]
            offset += 1
            labels.append(data[offset:offset + size].decode())
            offset += size
        offset += 1
        with Path("/fixture/queries").open("a") as log:
            log.write(".".join(labels) + "\\n")
        failure = Path("/fixture/fail").exists()
        flags = 0x8182 if failure else 0x8180
        response = data[:2] + struct.pack("!HHHHH", flags, 1, int(not failure), 0, 0) + data[12:offset + 4]
        if not failure:
            response += struct.pack("!HHHIH", 0xc00c, 1, 1, 0, 4) + ipaddress.ip_address(sys.argv[1]).packed
        self.wfile.write(struct.pack("!H", len(response)) + response)

with socketserver.ThreadingTCPServer(("0.0.0.0", 53), Handler) as server:
    server.serve_forever()
"""


class RoleDNSFixture:
    """Use the stock DNS server shape with controlled addresses and categories."""

    def __init__(self, case: TestCase, directory: Path, original: dict) -> None:
        self.proxy = directory / "proxy-resolver"
        self.direct = directory / "direct-resolver"
        network = "role-test-dns-" + directory.name
        # Public-class literals are used only inside this internal Docker network so geoip:private stays realistic.
        docker("network", "create", "--internal", "--subnet", "11.10.0.0/24", network, capture=True)
        case.addCleanup(docker, "network", "rm", network, capture=True)
        for label, address, answer, folder in (
            ("proxy", PROXY_DNS, PROXY_ANSWER, self.proxy),
            ("direct", DIRECT_DNS, DIRECT_ANSWER, self.direct),
        ):
            folder.mkdir()
            (folder / "server.py").write_text(DNS_SERVER)
            name = network + "-" + label
            docker(
                "run", "-d", "--name", name, "--network", network, "--ip", address,
                "--mount", f"type=bind,source={folder},target=/fixture",
                "python:3.13-slim-trixie", "python3", "/fixture/server.py", answer, capture=True,
            )
            case.addCleanup(docker, "rm", "-f", name, capture=True)
            for _ in range(40):
                try:
                    with socket.create_connection((address, 53), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                case.fail(f"DNS fixture {label} did not start.")
        dns = original | {"disableCache": True, "queryStrategy": "UseIPv4"}
        proxy, direct, default = dns["servers"]
        proxy.update(address=f"tcp://{PROXY_DNS}:53", domains=["full:" + OVERLAP])
        direct.update(address=f"tcp://{DIRECT_DNS}:53", domains=["full:" + OVERLAP, "full:" + DOMESTIC])
        default["address"] = f"tcp://{PROXY_DNS}:53"
        self.path = directory / "dns-overrides.json"
        self.path.write_text(json.dumps(dns))

    def stop_proxy_answers(self) -> None:
        (self.proxy / "fail").touch()

    def queries(self, resolver: str) -> list[str]:
        log = (self.proxy if resolver == "proxy" else self.direct) / "queries"
        return log.read_text().splitlines() if log.is_file() else []


def query_a(port: int, name: str) -> str | None:
    """Send an A query to a test Xray DNS inbound and read its first IPv4 answer."""
    labels = [label.encode() for label in name.split(".")]
    wire_name = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    query = struct.pack("!6H", 123, 0x0100, 1, 0, 0, 0) + wire_name + struct.pack("!HH", 1, 1)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as client, client.makefile("rb") as stream:
            client.sendall(struct.pack("!H", len(query)) + query)
            frame = stream.read(2)
            if len(frame) != 2:
                return None
            payload = stream.read(struct.unpack("!H", frame)[0])
    except (ConnectionResetError, TimeoutError):
        return None
    if len(payload) < 12:
        return None
    _, flags, _, answers, _, _ = struct.unpack("!6H", payload[:12])
    return socket.inet_ntoa(payload[-4:]) if answers and flags & 0xf == 0 else None
