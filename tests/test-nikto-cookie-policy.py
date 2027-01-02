#!/usr/bin/env python3
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
from nikto_cookie_policy import CookiePolicyError, build_static_cookie


def cookie(name="PHPSESSID", value="abc123", **changes):
    item = {
        "name": name, "value": value, "domain": "example.test",
        "include_subdomains": False, "path": "/", "secure": True,
        "expires": 0,
    }
    item.update(changes)
    return item


class NiktoCookiePolicyTests(unittest.TestCase):
    def payload(self, *cookies):
        return {"version": 2, "label": "test", "host": "example.test",
                "cookies": list(cookies)}

    def test_multiple_root_cookies_are_preserved(self):
        result = build_static_cookie(self.payload(cookie(), cookie("theme", "dark")),
                                     "example.test", now=100)
        self.assertEqual(result, 'STATIC-COOKIE="PHPSESSID=abc123";"theme=dark"')

    def test_non_root_path_is_rejected(self):
        with self.assertRaisesRegex(CookiePolicyError, "non-root cookie Path"):
            build_static_cookie(self.payload(cookie(path="/dashboard")),
                                "example.test", now=100)

    def test_wrong_domain_is_rejected(self):
        with self.assertRaisesRegex(CookiePolicyError, "not valid"):
            build_static_cookie(self.payload(cookie(domain="other.test")),
                                "example.test", now=100)

    def test_parent_domain_cookie_matches_exact_target(self):
        result = build_static_cookie(
            self.payload(cookie(domain="example.test", include_subdomains=True)),
            "example.test", now=100)
        self.assertIn("PHPSESSID=abc123", result)

    def test_expired_cookie_is_not_sent(self):
        result = build_static_cookie(self.payload(cookie(expires=99), cookie("live", "still-valid")),
                                     "example.test", now=100)
        self.assertNotIn("PHPSESSID", result)
        self.assertIn("live=still-valid", result)

    def test_all_expired_cookies_are_rejected(self):
        with self.assertRaisesRegex(CookiePolicyError, "All saved session cookies"):
            build_static_cookie(self.payload(cookie(expires=99)),
                                "example.test", now=100)

    def test_duplicate_names_are_rejected(self):
        with self.assertRaisesRegex(CookiePolicyError, "Duplicate cookie names"):
            build_static_cookie(self.payload(cookie(), cookie(value="second")),
                                "example.test", now=100)

    def test_config_injection_characters_are_rejected(self):
        with self.assertRaisesRegex(CookiePolicyError, "cannot be represented"):
            build_static_cookie(self.payload(cookie(value='abc";UPDATES=yes')),
                                "example.test", now=100)

    def test_wrong_host_binding_is_rejected(self):
        with self.assertRaisesRegex(CookiePolicyError, "not bound"):
            build_static_cookie(self.payload(cookie()), "other.test", now=100)

    def test_legacy_payload_is_rejected(self):
        with self.assertRaisesRegex(CookiePolicyError, "lacks cookie-scope"):
            build_static_cookie({"version": 1, "host": "example.test"},
                                "example.test", now=100)


if __name__ == "__main__":
    unittest.main()
