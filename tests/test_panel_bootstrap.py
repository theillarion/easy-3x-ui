"""Tests for F-006: auto-generated panel credentials on empty interactive input."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from setup3ui.panel import bootstrap


class PanelBootstrapTests(TestCase):
    def test_empty_username_generates_name_and_keeps_manual_password(self) -> None:
        out = StringIO()
        with (
            patch("setup3ui.panel.bootstrap.os.isatty", return_value=True),
            patch("builtins.input", return_value=""),
            patch("setup3ui.panel.bootstrap.getpass.getpass", side_effect=["secret-pw", "secret-pw"]) as gp,
            redirect_stdout(out),
        ):
            name, pw, gen_name, gen_pw = bootstrap.resolve_credentials({}, interactive=True)
        self.assertRegex(name, r"^admin_[0-9a-f]{8}$")
        self.assertEqual(pw, "secret-pw")
        self.assertTrue(gen_name)
        self.assertFalse(gen_pw)
        self.assertEqual(gp.call_count, 2)
        self.assertIn("Leave username or password empty", out.getvalue())

    def test_empty_password_generates_password_without_confirmation(self) -> None:
        with (
            patch("setup3ui.panel.bootstrap.os.isatty", return_value=True),
            patch("builtins.input", return_value="custom_admin"),
            patch("setup3ui.panel.bootstrap.getpass.getpass", side_effect=[""]) as gp,
            redirect_stdout(StringIO()),
        ):
            name, pw, gen_name, gen_pw = bootstrap.resolve_credentials({}, interactive=True)
        self.assertEqual(name, "custom_admin")
        self.assertGreaterEqual(len(pw), 20)
        self.assertFalse(gen_name)
        self.assertTrue(gen_pw)
        gp.assert_called_once_with("Panel password: ")

    def test_both_empty_generate_both_and_manual_mismatch_retries(self) -> None:
        with (
            patch("setup3ui.panel.bootstrap.os.isatty", return_value=True),
            patch("builtins.input", return_value="   "),
            patch("setup3ui.panel.bootstrap.getpass.getpass", side_effect=[""]),
            redirect_stdout(StringIO()),
        ):
            name, pw, gen_name, gen_pw = bootstrap.resolve_credentials({}, interactive=True)
        self.assertRegex(name, r"^admin_[0-9a-f]{8}$")
        self.assertTrue(gen_name and gen_pw)

        out = StringIO()
        with (
            patch("setup3ui.panel.bootstrap.os.isatty", return_value=True),
            patch("builtins.input", return_value="admin"),
            patch("setup3ui.panel.bootstrap.getpass.getpass", side_effect=["pw1", "pw2", "pw1", "pw1"]),
            redirect_stdout(out),
        ):
            name2, pw2 = bootstrap.credentials({}, interactive=True)
        self.assertEqual((name2, pw2), ("admin", "pw1"))
        self.assertIn("Passwords do not match. Try again.", out.getvalue())

    def test_non_interactive_missing_credentials_fails(self) -> None:
        with (
            patch("setup3ui.panel.bootstrap.os.isatty", return_value=True),
            self.assertRaisesRegex(ValueError, "Set admin_username and admin_password"),
        ):
            bootstrap.resolve_credentials({}, interactive=False)
        with (
            patch("setup3ui.panel.bootstrap.os.isatty", return_value=False),
            self.assertRaisesRegex(ValueError, "Set admin_username and admin_password"),
        ):
            bootstrap.resolve_credentials({}, interactive=True)
