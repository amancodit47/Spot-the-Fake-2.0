import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.services.url_policy import classify_destination, is_trusted_loopback_url


class DestinationPolicyTests(unittest.TestCase):
    def test_local_development_loopback_urls_are_trusted(self):
        for url in (
            "http://127.0.0.1:8000/docs",
            "http://127.22.33.44:8000/docs",
            "http://127.1:8000/docs",
            "http://2130706433:8000/docs",
            "http://0x7f000001:8000/docs",
            "http://0177.0.0.1:8000/docs",
            "http://localhost:8000/docs",
            "http://api.localhost:8000/docs",
            "http://localhost.:8000/docs",
            "http://[::1]:8000/docs",
            "http://[0:0:0:0:0:0:0:1]:8000/docs",
            "http://[::ffff:7f00:1]:8000/docs",
        ):
            with self.subTest(url=url):
                self.assertTrue(is_trusted_loopback_url(url))
                self.assertEqual(classify_destination(url), "loopback")

    def test_public_ip_and_lookalike_hostnames_are_not_loopback(self):
        for url in (
            "https://8.8.8.8/",
            "https://localhost.attacker.com/",
            "https://notlocalhost.com/",
        ):
            with self.subTest(url=url):
                self.assertFalse(is_trusted_loopback_url(url))
                self.assertEqual(classify_destination(url), "public")

    def test_private_and_link_local_networks_are_not_automatically_trusted(self):
        for url in (
            "http://10.0.0.5/",
            "http://172.20.1.5/",
            "http://192.168.1.5/",
            "http://169.254.1.5/",
            "http://[fc00::1]/",
            "http://[fe80::1]/",
        ):
            with self.subTest(url=url):
                self.assertFalse(is_trusted_loopback_url(url))
                self.assertEqual(classify_destination(url), "private-network")

    def test_credentials_and_malformed_urls_are_never_trusted(self):
        for url in (
            "http://user:password@127.0.0.1:8000/docs",
            "http://127.0.0.1@attacker.com/",
            "http://localhost..:8000/docs",
            "http://localhost:99999/docs",
            "http://localhost:notaport/docs",
            "http://127.999.0.1/",
            "http://[::1:8000/docs",
            "file:///etc/hosts",
            "http://bad_host/",
        ):
            with self.subTest(url=url):
                self.assertFalse(is_trusted_loopback_url(url))
                self.assertEqual(classify_destination(url), "invalid")


if __name__ == "__main__":
    unittest.main()
