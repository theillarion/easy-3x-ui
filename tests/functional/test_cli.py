"""Exercise the public shell entry points in the Debian sandbox."""

import errno
import functools
import hashlib
import json
import os
import pty
import select
import shutil
import signal
import sqlite3
import ssl
import stat
import subprocess
import tarfile
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent
from threading import Thread
from time import monotonic
from unittest import TestCase

import yaml

from setup3ui import ASSETS
from setup3ui.config import read_config
from setup3ui.panel.role_state import plan_role
from setup3ui.panel.roles import load_role_inputs

ROOT = Path(__file__).resolve().parents[2]


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        pass


class CliTests(TestCase):
    def setUp(self) -> None:
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config = self.root / "config.yml"
        self.config.write_text(
            "domain: example.org\nemail: test@example.org\nreality: true\n",
            encoding="utf-8",
        )

    def run_cli(self, launcher: Path, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(launcher), *args, "--config", str(self.config)],
            check=False,
            cwd=self.root,
            text=True,
            capture_output=True,
            timeout=30,
        )

    def test_purge_after_old_uninstaller_left_country_cache(self) -> None:
        directory = self.root / "installation"
        directory.mkdir()
        cache = directory / "inbound-country.json"
        cache.write_text("{}")
        other = directory / "user-file"
        other.touch()
        args = ("uninstall", "--purge-data", "--yes", "--install-dir", str(directory))
        refused = self.run_cli(ROOT / "setup-3x-ui", *args)
        self.assertNotEqual(refused.returncode, 0)
        self.assertTrue(cache.exists())
        other.unlink()
        result = self.run_cli(ROOT / "setup-3x-ui", *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(directory.exists())

    def test_validate_and_render_from_other_directory(self) -> None:
        result = self.run_cli(ROOT / "setup-3x-ui", "validate")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["ports"]["TCP REALITY"], 443)
        result = self.run_cli(ROOT / "setup-3x-ui", "render-compose")
        self.assertEqual(result.returncode, 0, result.stderr)
        compose = yaml.safe_load(result.stdout)
        self.assertIn("certbot", compose["services"])
        self.assertEqual(compose["services"]["panel"]["network_mode"], "host")

        self.config.write_text(yaml.safe_dump({
            "role": "transit", "domain": "ru1.example.org", "email": "ops@example.org",
            "transit": {"allow_pending_exits": True},
            "cdn": [
                {"provider": "vk", "edge": "vk-edge.example.org", "path": "/media/vk-fixture"},
                {"provider": "beget", "edge": "b.example.org", "path": "/media/segment0.ts"},
            ],
        }), encoding="utf-8")
        validated = self.run_cli(ROOT / "setup-3x-ui", "validate")
        self.assertEqual(validated.returncode, 0, validated.stderr)
        self.assertEqual(json.loads(validated.stdout)["ports"]["REALITY local target"], 9443)
        caddy = self.run_cli(ROOT / "setup-3x-ui", "render-caddy")
        self.assertEqual(caddy.returncode, 0, caddy.stderr)
        self.assertIn("https://ru1.example.org:9443 {", caddy.stdout)
        self.assertIn("@reality tls sni ru1.example.org", caddy.stdout)
        self.assertIn("/media/vk-fixture", caddy.stdout)
        self.assertIn("/media/segment0.ts", caddy.stdout)
        self.assertIn("127.0.0.1:8081", caddy.stdout)
        self.assertIn("127.0.0.1:8080", caddy.stdout)

    def test_role_render_is_read_only_and_masks_exit_credentials(self) -> None:
        destination = self.root / "uninstalled"
        outbound = self.root / "exit.json"
        secret = "fixture-only-outbound-secret"
        outbound.write_text(json.dumps({
            "tag": "fixture-exit", "protocol": "vless", "settings": {"id": secret},
        }), encoding="utf-8")
        self.config.write_text(yaml.safe_dump({
            "role": "transit", "domain": "example.org", "email": "ops@example.org",
            "install_dir": str(destination), "transit": {"outbound_files": [str(outbound)]},
        }), encoding="utf-8")
        originals = {path: path.read_bytes() for path in self.root.iterdir()}
        launcher = ROOT / "setup-3x-ui"
        validation = self.run_cli(launcher, "validate")
        self.assertEqual(validation.returncode, 0, validation.stderr)
        self.assertEqual(json.loads(validation.stdout)["https"], "caddy")
        preview = self.run_cli(launcher, "render")
        self.assertEqual(preview.returncode, 0, preview.stderr)
        template = json.loads(preview.stdout)
        self.assertEqual(template["routing"]["rules"][-2]["balancerTag"], "proxy")
        self.assertEqual(template["routing"]["rules"][-1]["outboundTag"], "fixture-exit")
        self.assertIn("fixture-exit", preview.stdout)
        self.assertNotIn(secret, preview.stdout + preview.stderr)
        compose = self.run_cli(launcher, "render-compose")
        self.assertEqual(compose.returncode, 0, compose.stderr)
        self.assertIn("caddy", yaml.safe_load(compose.stdout)["services"])
        self.assertCountEqual(self.root.iterdir(), originals)
        for path, content in originals.items():
            self.assertEqual(path.read_bytes(), content)

        self.config.write_text(yaml.safe_dump({
            "role": "exit", "domain": "en1.example.org", "email": "ops@example.org",
            "install_dir": str(destination),
        }), encoding="utf-8")
        exit_preview = self.run_cli(launcher, "render")
        self.assertEqual(exit_preview.returncode, 0, exit_preview.stderr)
        exit_template = json.loads(exit_preview.stdout)
        self.assertEqual(
            exit_template["outbounds"][0]["streamSettings"]["sockopt"]["domainStrategy"],
            "ForceIPv4v6",
        )
        self.assertIn("warp", [o["tag"] for o in exit_template["outbounds"]])
        self.assertNotIn("placeholder-warp-secret-key", exit_preview.stdout + exit_preview.stderr)

        warp_file = self.root / "warp-outbound.json"
        warp_secret = "cli-fixture-warp-secret-key"
        warp_file.write_text(json.dumps({
            "tag": "warp", "protocol": "wireguard",
            "settings": {
                "secretKey": warp_secret,
                "address": ["172.16.0.2/32"],
                "reserved": [9, 8, 7],
                "peers": [{"publicKey": "cli-fixture-pub", "endpoint": "engage.cloudflareclient.com:2408"}],
            },
        }), encoding="utf-8")
        os.chmod(warp_file, 0o600)
        self.config.write_text(yaml.safe_dump({
            "role": "exit", "domain": "en1.example.org", "email": "ops@example.org",
            "install_dir": str(destination), "warp_outbound_file": str(warp_file),
        }), encoding="utf-8")
        exit_file_preview = self.run_cli(launcher, "render")
        self.assertEqual(exit_file_preview.returncode, 0, exit_file_preview.stderr)
        self.assertNotIn(warp_secret, exit_file_preview.stdout + exit_file_preview.stderr)

        warp_exit_outbound = self.root / "ru1-warp.json"
        warp_exit_outbound.write_text(json.dumps({
            "tag": "ru1-warp", "protocol": "vless", "settings": {"id": "fixture-warp-exit-secret"},
        }), encoding="utf-8")
        self.config.write_text(yaml.safe_dump({
            "role": "transit", "domain": "ru1.example.org", "email": "ops@example.org",
            "install_dir": str(destination),
            "transit": {"outbound_files": [str(outbound)], "warp_outbound_files": [str(warp_exit_outbound)]},
        }), encoding="utf-8")
        transit_warp_preview = self.run_cli(launcher, "render")
        self.assertEqual(transit_warp_preview.returncode, 0, transit_warp_preview.stderr)
        self.assertIn("proxy-warp", transit_warp_preview.stdout)
        self.assertNotIn("fixture-warp-exit-secret", transit_warp_preview.stdout + transit_warp_preview.stderr)
        transit_warp_caddy = self.run_cli(launcher, "render-caddy")
        self.assertEqual(transit_warp_caddy.returncode, 0, transit_warp_caddy.stderr)
        self.assertIn("@reality_warp tls sni warp.ru1.example.org", transit_warp_caddy.stdout)
        self.assertIn("https://warp.ru1.example.org:9444 {", transit_warp_caddy.stdout)
        self.config.write_text(yaml.safe_dump({
            "role": "transit", "domain": "example.org", "email": "ops@example.org",
            "install_dir": str(destination), "transit": {"outbound_files": [str(outbound)]},
        }), encoding="utf-8")

        outbound.write_text('{"settings": "' + secret, encoding="utf-8")
        for action in ("validate", "render"):
            failed = self.run_cli(launcher, action)
            self.assertEqual(failed.returncode, 1)
            self.assertIn("transit.outbound_files[0]", failed.stderr)
            self.assertNotIn(secret, failed.stdout + failed.stderr)
            self.assertFalse(destination.exists())

    def test_live_role_render_reads_installed_context_without_writing(self) -> None:
        destination = self.root / "installed"
        database = destination / "db" / "x-ui.db"
        database.parent.mkdir(parents=True)
        for name in ("roles", "presets"):
            shutil.copytree(ASSETS / name, destination / name)
        raw = {"role": "exit", "domain": "example.org", "email": "ops@example.org", "install_dir": str(destination)}
        self.config.write_text(yaml.safe_dump(raw), encoding="utf-8")
        saved_config = destination / "config.yml"
        saved_config.write_text(yaml.safe_dump(raw), encoding="utf-8")
        config = read_config(self.config, False)
        template = json.loads((ASSETS / "xray-default.json").read_text())
        template["outbounds"].append({
            "tag": "manual-kz", "protocol": "freedom", "settings": {"id": "fixture-only-credential"},
        })
        socks_password = "fixture-socks-password"
        template["inbounds"].append({
            "tag": "manual-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 1080,
            "settings": {"auth": "password", "accounts": [{"user": "fixture-user", "pass": socks_password}]},
        })
        manual = {"type": "field", "inboundTag": ["DIRECT3"], "outboundTag": "manual-kz"}
        template["routing"]["rules"].append(manual)
        plan = plan_role(config, load_role_inputs(config), template, {"subEnable": True}, {}, fresh=True)
        plan.template["routing"]["rules"][3]["outboundTag"] = "direct"
        with closing(sqlite3.connect(database)) as connection, connection:
            connection.execute("CREATE TABLE settings (key TEXT, value TEXT)")
            connection.execute("INSERT INTO settings VALUES ('xrayTemplateConfig', ?)", (json.dumps(plan.template),))
        state = destination / "role-state.json"
        state.write_text(json.dumps(plan.state), encoding="utf-8")
        initial = {path: path.read_bytes() for path in (database, state, saved_config)}

        launcher = ROOT / "setup-3x-ui"
        denied = self.run_cli(launcher, "render", "--force")
        self.assertEqual(denied.returncode, 1)
        self.assertIn("Use --force-role-conflicts", denied.stderr)
        preview = self.run_cli(launcher, "render", "--force-role-conflicts")
        self.assertEqual(preview.returncode, 0, preview.stderr)
        rendered = json.loads(preview.stdout)
        self.assertIn(manual, rendered["routing"]["rules"])
        socks, = (inbound for inbound in rendered["inbounds"] if inbound["tag"] == "manual-socks")
        self.assertEqual(socks["settings"]["accounts"], [{"user": "fixture-user", "pass": "[redacted]"}])
        self.assertNotIn(socks_password, preview.stdout + preview.stderr + denied.stdout + denied.stderr)
        self.assertNotIn("fixture-only-credential", preview.stdout + preview.stderr)
        self.assertNotIn("fixture-only-credential", denied.stdout + denied.stderr)
        for path, content in initial.items():
            self.assertEqual(path.read_bytes(), content)

        self.config.write_text(yaml.safe_dump(raw | {"role": "panel"}), encoding="utf-8")
        rejected = self.run_cli(launcher, "install", "--force-role-conflicts")
        self.assertEqual(rejected.returncode, 1)
        self.assertIn("from exit to panel", rejected.stderr)
        for path, content in initial.items():
            self.assertEqual(path.read_bytes(), content)

    def test_bad_config_and_force(self) -> None:
        with self.config.open("a", encoding="utf-8") as file:
            file.write("unknown: true\n")
        result = self.run_cli(ROOT / "setup-3x-ui", "validate")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Unknown config fields: unknown.", result.stderr)
        result = self.run_cli(ROOT / "setup-3x-ui", "validate", "--force")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Ignoring unknown config fields: unknown.", result.stderr)
        result = self.run_cli(ROOT / "setup-3x-ui", "render-caddy", "--force")
        self.assertEqual(result.returncode, 1)
        self.assertIn("render-caddy requires https: caddy.", result.stderr)

    def test_install_script_runs_checkout(self) -> None:
        self.assertEqual(os.geteuid(), 0, "Run these tests in the Debian sandbox.")
        result = self.run_cli(ROOT / "install.sh", "validate")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["https"], "certbot")

    @contextmanager
    def install_terminal(
        self, directory: Path, env: dict[str, str],
    ) -> Iterator[tuple[Callable[[str, str | None], None], Callable[[int], str]]]:
        pid, terminal = pty.fork()
        if pid == 0:
            os.chdir(directory)
            os.execve(ROOT / "install.sh", [str(ROOT / "install.sh")], env)

        output = bytearray()
        matched_until = 0
        reaped = False

        def read() -> bool:
            if not select.select([terminal], [], [], 10)[0]:
                self.fail(f"Installer stopped responding: {output.decode(errors='replace')}")
            try:
                chunk = os.read(terminal, 4096)
            except OSError as exc:
                # Linux reports EIO when the final process closes the peer terminal.
                if exc.errno != errno.EIO:
                    raise
                return False
            output.extend(chunk)
            return bool(chunk)

        def expect(prompt: str, answer: str | None = None) -> None:
            nonlocal matched_until
            deadline = monotonic() + 15
            marker = prompt.encode()
            while (position := output.find(marker, matched_until)) < 0:
                if monotonic() >= deadline or not read():
                    self.fail(f"Missing prompt {prompt!r}: {output.decode(errors='replace')}")
            matched_until = position + len(marker)
            if answer is not None:
                os.write(terminal, answer.encode())

        def finish(code: int) -> str:
            nonlocal reaped
            while read():
                pass
            _, status = os.waitpid(pid, 0)
            reaped = True
            transcript = output.decode(errors="replace")
            self.assertEqual(os.waitstatus_to_exitcode(status), code, transcript)
            return transcript

        try:
            yield expect, finish
        finally:
            os.close(terminal)
            if not reaped:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)

    def test_install_script_resumes_sni_after_ctrl_c_from_another_directory(self) -> None:
        temporary = TemporaryDirectory(dir="/var/lib")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        draft = root / "state" / "install-draft.json"
        target = root / "custom-panel"
        other = self.root / "other"
        other.mkdir()
        (self.root / "sitecustomize.py").write_text(dedent(f"""
            from pathlib import Path
            from time import sleep
            from setup3ui import install_draft
            from setup3ui import cli
            from setup3ui.deploy import install as deployment
            from setup3ui.host import reality
            from setup3ui.panel.bootstrap import credentials

            install_draft.STATE_DIRECTORY = Path({str(draft.parent)!r})
            cli._managed_installation = lambda default: None

            def probe(name, target):
                sleep(1.5)
                if name == "failed.example.net":
                    return reality.Probe(name, None, "TLS check timed out")
                return reality.Probe(name, 42 if name == "first.example.net" else 10)

            def fail_after_credentials(config, ports, *, source, interactive):
                credentials(config, interactive=interactive)
                raise ValueError("fixture deploy failure")

            reality.SNI_CHOICES = ("first.example.net", "failed.example.net", "second.example.net")
            reality.probe = probe
            reality._ping = lambda name: "1 ms"
            deployment.install = fail_after_credentials
        """), encoding="utf-8")
        env = os.environ | {
            "PYTHONPATH": f"{self.root}:{ROOT}", "SUDO_USER": "fixture",
            "TERM": "xterm", "COLUMNS": "80", "NO_COLOR": "",
        }

        with self.install_terminal(self.root, env) as (expect, finish):
            expect("existing panel [install]:", "\n")
            expect("Installation directory [/opt/3x-ui]:", f"{root / 'missing' / 'panel'}\n")
            expect("The installation parent directory does not exist", f"{target}\n")
            expect("Role (panel, transit, exit, or none) [none]:", "\n")
            expect("HTTPS with certbot or caddy", "caddy\n")
            expect("Main domain:", "example.org\n")
            expect("Panel domain", "\n")
            expect("Subscription domain", "\n")
            expect("ACME contact email", "test@example.org\n")
            expect("Panel port", "\n")
            expect("Subscription port", "\n")
            expect("Use TCP REALITY", "y\n")
            expect("Use direct XHTTP REALITY", "y\n")
            expect("TCP REALITY backend port", "\n")
            expect("Direct XHTTP port", "\n")
            expect("Direct XHTTP path, or generate", "generate\n")
            expect("Add a CDN XHTTP backend", "n\n")
            expect("Enable nftguard [Y/n]", "n\n")
            expect("Find REALITY SNI automatically?", "y\n")
            expect("REALITY scan type", "top10\n")
            expect("Top 10: checking TLS", "\x03")
            output = finish(130)
        self.assertIn("\x1b[1;36mInstallation directory", output)
        self.assertIn("HTTPS & domains", output)
        self.assertIn("Transports", output)
        self.assertIn("Scanner protection", output)
        self.assertIn("Run the same command to reopen the installation draft.", output)
        self.assertNotIn("REALITY SNI number", output)

        state = json.loads(draft.read_text())
        self.assertEqual(state["answers"]["install_dir"], str(target))
        self.assertEqual(stat.S_IMODE(draft.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(draft.parent.stat().st_mode), 0o700)
        self.assertEqual(draft.stat().st_uid, 0)
        self.assertFalse(target.exists())
        self.assertEqual(state["results"], {})

        with self.install_terminal(other, env) as (expect, finish):
            expect("Continue the unfinished installation? [Y/n]", "\n")
            expect("0/3  1s", "\n")
            expect("REALITY SNI number", "invalid\n")
            expect("Choose a number from the list or m.")
            expect("REALITY SNI number", "\x03")
            output = finish(130)
        self.assertIn("3/3", output)
        self.assertIn("0/3  1s", output)
        self.assertIn("TLS check timed out", output)
        self.assertLess(output.index("second.example.net"), output.index("first.example.net"))
        state = json.loads(draft.read_text())
        self.assertEqual(state["version"], 1)
        self.assertEqual(state["results"], {"sni.auto.0": ["second.example.net", "first.example.net"]})
        self.assertNotIn("sni.auto.0.pick", state["answers"])

        with self.install_terminal(other, env | {"TERM": "dumb"}) as (expect, finish):
            expect("Continue the unfinished installation? [Y/n]", "y\n")
            expect("REALITY SNI number", "2\n")
            expect("Install with caddy?", "y\n")
            expect("Panel username:", "fixture-operator\n")
            expect("Panel password:", "fixture-only-password\n")
            expect("Confirm panel password:", "fixture-wrong-password\n")
            expect("Passwords do not match. Try again.")
            expect("Panel password:", "fixture-only-password\n")
            expect("Confirm panel password:", "fixture-only-password\n")
            output = finish(1)
        self.assertIn("1. second.example.net\r\n2. first.example.net", output)
        self.assertIn("Review & apply", output)
        self.assertIn("first.example.net:443", output)
        self.assertIn(state["answers"]["direct_xhttp_path"], output)
        self.assertNotIn("Top 10: checking TLS", output)
        self.assertNotIn("\x1b[", output)
        self.assertNotIn("HTTPS with certbot or caddy", output)
        self.assertIn("fixture deploy failure", output)
        self.assertNotIn("fixture-only-password", output)
        self.assertNotIn("fixture-wrong-password", output)
        self.assertNotIn("fixture-only-password", draft.read_text())
        self.assertNotIn("fixture-operator", draft.read_text())

        with self.install_terminal(other, env) as (expect, finish):
            expect("Continue the unfinished installation? [Y/n]", "n\n")
            expect("existing panel [install]:", "\x03")
            finish(130)
        self.assertFalse(draft.exists())

    def test_install_script_resumes_explicit_role_overrides(self) -> None:
        temporary = TemporaryDirectory(dir="/var/lib")
        self.addCleanup(temporary.cleanup)
        state = Path(temporary.name) / "state"
        target = Path(temporary.name) / "custom-panel"
        override = self.root / "node.yml"
        override.write_text(
            "https: certbot\nnftguard:\n  enable_vk_output: false\nadmin_password: fixture-only-password\n",
            encoding="utf-8",
        )
        (self.root / "sitecustomize.py").write_text(dedent(f"""
            from pathlib import Path
            from setup3ui import cli, install_draft

            install_draft.STATE_DIRECTORY = Path({str(state)!r})
            cli._managed_installation = lambda default: None
        """), encoding="utf-8")
        env = os.environ | {
            "PYTHONPATH": f"{self.root}:{ROOT}", "SUDO_USER": "fixture", "TERM": "dumb",
        }
        with self.install_terminal(self.root, env) as (expect, finish):
            expect("existing panel [install]:", "\n")
            expect("Installation directory", f"{target}\n")
            expect("Role (panel, transit, exit, or none)", "exit\n")
            expect("Main domain:", "example.org\n")
            expect("ACME contact email", "ops@example.org\n")
            expect("Direct XHTTP path, or generate", "\n")
            expect("IPv4 addresses/CIDRs", "192.0.2.8\n")
            expect("IPv6 addresses/CIDRs", "-\n")
            expect("Install with caddy?", "e\n")
            expect("Node overrides YAML path", f"{override.name}\n")
            expect("Install with certbot?", "n\n")
            output = finish(0)
        self.assertRegex(output, r"VK/MAX/OK output\s+Blocked")
        self.assertRegex(output, r"VK/MAX/OK output\s+Allowed")
        self.assertNotIn("fixture-only-password", output)
        self.assertNotIn("Find REALITY SNI", output)
        draft = state / "install-draft.json"
        saved = draft.read_text(encoding="utf-8")
        answers = json.loads(saved)["answers"]
        self.assertEqual(answers["node_overrides_file"], str(override))
        self.assertEqual(answers["nftguard.allow_cidrs"], "192.0.2.8/32")
        self.assertNotIn("fixture-only-password", saved)
        with self.install_terminal(Path(temporary.name), env) as (expect, finish):
            expect("Continue the unfinished installation? [Y/n]", "y\n")
            expect("Install with certbot?", "n\n")
            resumed = finish(0)
        self.assertRegex(resumed, r"VK/MAX/OK output\s+Allowed")
        self.assertRegex(resumed, r"Scanner protection\s+Enforcing")
        self.assertNotIn("Node overrides YAML path", resumed)
        self.assertFalse(target.exists())

    def test_install_script_runs_from_https(self) -> None:
        self.assertEqual(os.geteuid(), 0, "Run these tests in the Debian sandbox.")
        cert, key = self.root / "cert.pem", self.root / "key.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
            ],
            check=True,
            capture_output=True,
            timeout=30,
        )
        shutil.copyfile(ROOT / "install.sh", self.root / "install.sh")
        with tarfile.open(self.root / "source.tar.gz", "w:gz") as archive:
            for name in ("setup_3x_ui.py", "setup3ui"):
                archive.add(ROOT / name, arcname=f"easy-3x-ui-master/{name}")
        handler = functools.partial(QuietHandler, directory=self.root)
        with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(cert, key)
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            thread = Thread(target=server.serve_forever)
            thread.start()
            try:
                base_url = f"https://127.0.0.1:{server.server_port}"
                env = os.environ | {
                    "CURL_CA_BUNDLE": str(cert),
                    "SETUP_3X_UI_SOURCE_URL": f"{base_url}/source.tar.gz",
                }
                result = subprocess.run(
                    [
                        "sh",
                        "-c",
                        'url=$1; shift; sh -c "$(curl -fsSL "$url/install.sh")" -- "$@"',
                        "test-install",
                        base_url,
                        "validate",
                        "--config",
                        str(self.config),
                    ],
                    check=False,
                    cwd=self.root,
                    env=env,
                    text=True,
                    capture_output=True,
                    timeout=45,
                )
            finally:
                server.shutdown()
                thread.join()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["ports"]["TCP REALITY"], 443)

    def test_shell_resolves_yaml_sni_before_install_or_reconfigure(self) -> None:
        directory = self.root / "install"
        saved = directory / "config.yml"
        openssl = self.root / "openssl"
        openssl.write_text(
            "#!/bin/sh\n"
            'case " $* " in *" -servername $SNI_FIXTURE_OK "*) echo "ALPN protocol: h2";; *) exit 1;; esac\n',
            encoding="utf-8",
        )
        openssl.chmod(0o755)
        # Fixture the deployment boundary. Integration tests exercise the real panel and Caddy.
        (self.root / "sitecustomize.py").write_text(
            dedent("""
                from contextlib import nullcontext
                from pathlib import Path
                from unittest.mock import patch

                import yaml

                def save(config):
                    path = Path(config["install_dir"]) / "config.yml"
                    path.parent.mkdir(exist_ok=True)
                    path.write_text(yaml.safe_dump({
                        key: value for key, value in config.items() if not key.startswith("admin_")
                    }))

                def install(config, *args, **kwargs):
                    save(config)
                    print("Fixture installed.")

                def apply_config(directory, current, desired, auth, *, interactive):
                    save(desired)
                    print("Fixture reconfigured.")

                patch("setup3ui.deploy.install.install", install).start()
                patch("setup3ui.deploy.reconfigure.apply_config", apply_config).start()
                patch("setup3ui.deploy.managed.operation_lock", nullcontext).start()
                patch("setup3ui.deploy.managed.managed_directory", lambda path: path).start()
                patch("setup3ui.cli.deploy_when_requested").start()
            """),
            encoding="utf-8",
        )
        self.config.write_text(
            f"domain: example.org\nemail: test@example.org\nhttps: caddy\nreality: true\n"
            f"install_dir: {directory}\nreality_sni_auto: true\n"
            "reality_sni: [bad.example.org, backup.example.org]\nadmin_password: fixture-secret\n",
            encoding="utf-8",
        )

        def run(config: Path, compatible: str) -> subprocess.CompletedProcess[str]:
            env = os.environ | {
                "PATH": f"{self.root}:{os.environ['PATH']}",
                "PYTHONPATH": f"{self.root}:{ROOT}",
                "SNI_FIXTURE_OK": compatible,
            }
            return subprocess.run(
                [str(ROOT / "install.sh"), "--config", str(config)],
                cwd=self.root, env=env, text=True, capture_output=True, timeout=30, check=False,
            )

        result = run(self.config, "www.apple.com")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Fixture installed.", result.stdout)
        self.assertNotIn("fixture-secret", result.stdout + result.stderr)
        config = yaml.safe_load(saved.read_text())
        self.assertEqual(config["reality_sni"], ["www.apple.com"])
        self.assertEqual(config["reality_target"], "www.apple.com:443")
        self.assertNotIn("reality_sni_auto", config)
        self.assertNotIn("admin_password", config)
        result = run(saved, "")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Settings already match.", result.stdout)
        result = run(self.config, "backup.example.org")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Fixture reconfigured.", result.stdout)
        self.assertEqual(yaml.safe_load(saved.read_text())["reality_sni"], ["backup.example.org"])
        before = saved.read_bytes()
        result = run(self.config, "")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("No fallback REALITY SNI in reality_sni passed", result.stderr)
        self.assertEqual(saved.read_bytes(), before)

    def test_installer_update_replaces_cli_only_after_hash_check(self) -> None:
        self.assertEqual(
            os.environ.get("SUITE"),
            "trixie",
            "Run in the Debian 13 sandbox.",
        )
        archive = self.root / "installer.tar.gz"
        with tarfile.open(archive, "w:gz") as bundle:
            bundle.add(ROOT / "setup_3x_ui.py", arcname="setup_3x_ui.py")
            bundle.add(
                ROOT / "setup3ui",
                arcname="setup3ui",
                filter=lambda entry: (
                    None if "__pycache__" in Path(entry.name).parts else entry
                ),
            )
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        command = [
            str(ROOT / "setup-3x-ui"),
            "update",
            "--component",
            "installer",
            "--installer-source",
            str(archive),
            "--sha256",
        ]
        launcher = Path("/usr/local/bin/setup-3x-ui")
        before = launcher.read_bytes() if launcher.exists() else None
        result = subprocess.run(
            [*command, "0" * 64],
            cwd=self.root,
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("SHA-256 does not match", result.stderr)
        self.assertEqual(launcher.read_bytes() if launcher.exists() else None, before)
        result = subprocess.run(
            [*command, digest],
            cwd=self.root,
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Installer files updated.", result.stdout)
        result = self.run_cli(launcher, "validate")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["ports"]["TCP REALITY"], 443)
