"""Create a new panel database."""

import getpass
import os
import re
import secrets
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from setup3ui.host.docker import docker

INIT = r"""
set -eu
IFS= read -r username
IFS= read -r password
/app/x-ui setting -username "$username" -password "$password"
unset username password
/app/x-ui setting -getApiToken -tokenName setup-3x-ui -tokenScope node-sync
"""


def generate_username() -> str:
    """Generate a random panel administrator username."""
    return f"admin_{secrets.token_hex(4)}"


def generate_password() -> str:
    """Generate a random URL-safe panel administrator password."""
    return secrets.token_urlsafe(18)


def resolve_credentials(config: Mapping[str, Any], *, interactive: bool = True) -> tuple[str, str, bool, bool]:
    """Read or interactively auto-generate panel credentials, returning generation flags."""
    name = config.get("admin_username")
    password = config.get("admin_password")
    generated_name = False
    generated_password = False
    if interactive and os.isatty(0) and (name is None or password is None):
        print("Leave username or password empty to generate automatically.")
        if name is None:
            entered_name = input("Panel username: ").strip()
            if entered_name:
                name = entered_name
            else:
                name = generate_username()
                generated_name = True
        if password is None:
            while True:
                entered_password = getpass.getpass("Panel password: ")
                if not entered_password:
                    password = generate_password()
                    generated_password = True
                    break
                if entered_password == getpass.getpass("Confirm panel password: "):
                    password = entered_password
                    break
                print("Passwords do not match. Try again.")
    if not all(
        isinstance(value, str) and value.strip() and not any(c in value for c in "\0\r\n") for value in (name, password)
    ):
        raise ValueError("Set admin_username and admin_password or run install in a terminal.")
    assert isinstance(name, str) and isinstance(password, str)
    return name, password, generated_name, generated_password


def credentials(config: Mapping[str, Any], *, interactive: bool = True) -> tuple[str, str]:
    """Read the credentials for a new panel."""
    name, password, _, _ = resolve_credentials(config, interactive=interactive)
    return name, password


def initialize_database(
    install_dir: Path,
    image: str,
    username: str,
    password: str,
) -> str:
    """Create a new database and return its node token."""
    result = docker(
        "run",
        "--rm",
        "-i",
        "--network",
        "none",
        "--mount",
        f"type=bind,source={install_dir / 'db'},target=/etc/x-ui",
        "--entrypoint",
        "/bin/sh",
        image,
        "-c",
        INIT,
        capture=True,
        input_text=f"{username}\n{password}\n",
    )
    os.chmod(install_dir / "db" / "x-ui.db", 0o600)
    token = re.search(r"(?m)^apiToken:\s*([A-Za-z0-9_-]+)\s*$", result.stdout)
    if not token:
        raise ValueError("Could not create a node API token.")
    return token.group(1)
