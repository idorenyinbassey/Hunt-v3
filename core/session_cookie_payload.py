#!/usr/bin/env python3
"""Convert curl's Netscape cookie jar into a host-bound encrypted payload."""
import json
import re
import sys
import time


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: session_cookie_payload.py LABEL HOST")
    label, host = sys.argv[1:3]
    cookies = []
    names = set()
    for raw in sys.stdin:
        line = raw.rstrip("\r\n")
        if not line:
            continue
        if line.startswith("#HttpOnly_"):
            line = line[len("#HttpOnly_"):]
        elif line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 7:
            continue
        domain, include_subdomains, path, secure, expires, name, value = fields
        domain = domain.lstrip(".").lower()
        if not domain or not (host == domain or host.endswith("." + domain)):
            continue
        if not path.startswith("/") or not name or name in names:
            raise SystemExit("Cookie jar contains an invalid or ambiguous cookie.")
        if any(ord(ch) < 0x21 or ord(ch) == 0x7f for ch in name + value + path + domain):
            raise SystemExit("Cookie jar contains invalid control characters.")
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            raise SystemExit("Cookie jar contains an invalid cookie name.")
        if not re.fullmatch(r"[\\x21\\x23-\\x2B\\x2D-\\x3A\\x3C-\\x5B\\x5D-\\x7E]*", value):
            raise SystemExit("Cookie jar contains a cookie value unsafe for HTTP headers.")
        try:
            expiry = int(expires or "0")
        except ValueError:
            raise SystemExit("Cookie jar contains an invalid expiry.")
        if expiry and expiry <= int(time.time()):
            continue
        names.add(name)
        cookies.append({
            "name": name, "value": value, "domain": domain,
            "include_subdomains": include_subdomains.upper() == "TRUE",
            "path": path, "secure": secure.upper() == "TRUE",
            "expires": expiry,
        })
    if not cookies:
        raise SystemExit("No unexpired cookies for the bound target were found.")
    header = "Cookie: " + "; ".join(c["name"] + "=" + c["value"] for c in cookies)
    json.dump({"version": 2, "label": label, "host": host,
               "cookie": header, "cookies": cookies},
              sys.stdout, separators=(",", ":"))


if __name__ == "__main__":
    main()
