#!/usr/bin/env python3
"""Build a Nikto STATIC-COOKIE value only when cookie scope is safe to preserve.

Nikto's current STATIC-COOKIE implementation uses override mode, which ignores
cookie domain/path/secure restrictions and does not implement expiry. HUNT
therefore permits only unexpired cookies scoped to Path=/ and the exact target
host (or a valid parent-domain cookie that matches that host).
"""
import json
import os
import re
import sys
import time


class CookiePolicyError(ValueError):
    pass


_COOKIE_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_COOKIE_VALUE = re.compile(r"[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]*")


def build_static_cookie(payload, expected_host, now=None):
    now = int(time.time()) if now is None else int(now)
    if not isinstance(payload, dict) or payload.get("version") != 2:
        raise CookiePolicyError("Saved session lacks cookie-scope metadata; log in again.")
    if payload.get("host") != expected_host:
        raise CookiePolicyError("Saved session is not bound to this exact host.")
    cookies = payload.get("cookies")
    if not isinstance(cookies, list) or not cookies:
        raise CookiePolicyError("Saved cookie metadata is empty or invalid.")

    selected = []
    seen = set()
    for cookie in cookies:
        if not isinstance(cookie, dict):
            raise CookiePolicyError("Saved cookie metadata contains an invalid entry.")
        name, value = cookie.get("name"), cookie.get("value")
        domain = cookie.get("domain")
        path = cookie.get("path")
        include_subdomains = cookie.get("include_subdomains") is True
        expires = cookie.get("expires", 0)
        if not isinstance(name, str) or not _COOKIE_NAME.fullmatch(name):
            raise CookiePolicyError("A saved cookie has an invalid name.")
        if not isinstance(value, str) or not _COOKIE_VALUE.fullmatch(value):
            raise CookiePolicyError("A saved cookie value cannot be represented safely in Nikto config.")
        if not isinstance(domain, str) or not domain:
            raise CookiePolicyError("A saved cookie has no valid domain binding.")
        domain = domain.lstrip(".").lower()
        host = expected_host.lower()
        if host != domain and not (include_subdomains and host.endswith("." + domain)):
            raise CookiePolicyError("A saved cookie is not valid for the exact Nikto target host.")
        if path != "/":
            raise CookiePolicyError("Nikto cannot preserve a non-root cookie Path; authenticated scan refused.")
        if not isinstance(expires, int) or expires < 0:
            raise CookiePolicyError("A saved cookie has an invalid expiry.")
        if expires and expires <= now:
            continue
        if name in seen:
            raise CookiePolicyError("Duplicate cookie names cannot be represented safely by Nikto.")
        seen.add(name)
        selected.append((name, value))

    if not selected:
        raise CookiePolicyError("All saved session cookies have expired; log in again.")
    return "STATIC-COOKIE=" + ";".join(f'"{name}={value}"' for name, value in selected)


def main():
    if len(sys.argv) not in (3, 4):
        raise SystemExit("usage: nikto_cookie_policy.py SESSION_JSON EXPECTED_HOST [COOKIE_HEADER_FILE]")
    try:
        with open(sys.argv[1], encoding="utf-8") as stream:
            payload = json.load(stream)
        result = build_static_cookie(payload, sys.argv[2])
        if len(sys.argv) == 4:
            valid = [c for c in payload["cookies"] if not c.get("expires") or c["expires"] > int(time.time())]
            header = "Cookie: " + "; ".join(c["name"] + "=" + c["value"] for c in valid) + "\\n"
            with open(sys.argv[3], "w", encoding="utf-8") as stream:
                stream.write(header)
            os.chmod(sys.argv[3], 0o600)
        print(result)
    except (OSError, json.JSONDecodeError, CookiePolicyError) as exc:
        print(f"Nikto authenticated cookie policy: {exc}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
