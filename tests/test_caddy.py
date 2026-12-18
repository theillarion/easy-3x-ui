"""Check Caddyfile rendering for local and external transit REALITY modes."""

from unittest import TestCase

from setup3ui.config import validate_config
from setup3ui.deploy.caddy import render_caddy


class CaddyRenderTests(TestCase):
    base = {
        "role": "transit",
        "domain": "ru1.example.org",
        "email": "ops@example.org",
        "transit": {"allow_pending_exits": True},
    }

    def test_transit_local_mode_renders_loopback_target_and_port80_redirect(self) -> None:
        config = validate_config(self.base)
        caddyfile = render_caddy(config)
        self.assertIn("@reality tls sni ru1.example.org", caddyfile)
        self.assertIn("servers 127.0.0.1:9443 {\n\t\tprotocols h1 h2\n\t}", caddyfile)
        self.assertIn("http://ru1.example.org {\n\tredir https://{host}{uri} 308\n}", caddyfile)
        self.assertIn(
            "https://ru1.example.org:9443 {\n\tbind 127.0.0.1\n\timport public_tls\n\troot * /srv\n\tfile_server\n}",
            caddyfile,
        )
        self.assertNotIn("\nru1.example.org {", caddyfile)

    def test_transit_external_mode_renders_public_site_and_staging_block(self) -> None:
        config = validate_config(
            self.base | {"reality_sni_mode": "external", "reality_sni": ["www.microsoft.com"]}
        )
        caddyfile = render_caddy(config)
        self.assertIn("@reality tls sni www.microsoft.com", caddyfile)
        self.assertIn("\nru1.example.org {\n\timport public_tls\n\troot * /srv\n\tfile_server\n}", caddyfile)
        self.assertNotIn("127.0.0.1:9443", caddyfile)

        staged = render_caddy(config, staging_local_target=("ru1.example.org", 9443))
        self.assertIn("https://:9443 {\n\tbind 127.0.0.1\n\t@site host ru1.example.org", staged)
        self.assertIn("\nru1.example.org {\n\timport public_tls\n\troot * /srv\n\tfile_server\n}", staged)

    def test_transit_local_with_cdn_keeps_distinct_origin_on_443(self) -> None:
        config = validate_config(
            self.base | {"cdn": [{"provider": "selectel", "edge": "edge.example.org"}]}
        )
        caddyfile = render_caddy(config)
        self.assertIn("node.ru1.example.org {\n\timport public_tls", caddyfile)
        self.assertIn("https://ru1.example.org:9443 {", caddyfile)
