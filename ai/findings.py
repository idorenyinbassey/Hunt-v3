"""Turn module output files into short, redacted findings."""
import hashlib
import json
import re
from urllib.parse import parse_qsl, urlsplit

from policy import ROOT, normalize_hostname, scope_check

MAX_BYTES = 5 * 1024 * 1024
SEVERITY = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "candidate": 5}
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
URL = re.compile(r"https?://[^\s\"'<>\]]+")


def redact(text, limit=200):
    text = ANSI.sub("", str(text))
    text = URL.sub(lambda m: safe_url(m.group(0)), text)
    text = re.sub(r"(?i)\b(authorization|cookie|set-cookie|x-api-key)\s*[:=].*", r"\1: [redacted]", text)
    text = re.sub(r"(?i)\b(token|secret|passw(?:or)?d|api[_-]?key|session(?:id)?)(\s*[:=]\s*)\S+", r"\1\2[redacted]", text)
    text = re.sub(r"[\w.+-]+@[\w-]+\.[\w.]+", "[email]", text)
    text = re.sub(r"\b(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{24,}(?:\.[A-Za-z0-9_-]+)*", "[redacted]", text)
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", " ", text)[:limit]


def safe_url(url):
    """Keep scheme, host, path and parameter names; drop every value."""
    try:
        p = urlsplit(url)
        path = "/".join("[id]" if len(s) >= 20 else s for s in p.path.split("/"))
        names = dict.fromkeys(k[:40] for k, _ in parse_qsl(p.query, keep_blank_values=True))
        query = "?" + "&".join(n + "=" for n in names) if names else ""
        return f"{p.scheme}://{p.hostname}{':%d' % p.port if p.port else ''}{path}{query}"
    except ValueError:
        return "[unparseable url]"


def files(*patterns):
    for pattern in patterns:
        for path in sorted(ROOT.glob(pattern))[-200:]:
            try:
                if path.resolve().is_relative_to(ROOT) and path.is_file() and path.stat().st_size <= MAX_BYTES:
                    yield path
            except OSError:
                continue


def lines(path):
    return ANSI.sub("", path.read_text(encoding="utf-8", errors="replace")).splitlines()


def load_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None


def on_host(value, host, allow_subdomains=False):
    try:
        found = urlsplit(value if "://" in value else "//" + value).hostname
        if not found:
            return False
        found = normalize_hostname(found)
        if found == host:
            return True
        if allow_subdomains and found.endswith("." + host):
            try:
                scope_check(found)
                return True
            except SystemExit:
                return False
        return False
    except (ValueError, UnicodeError):
        return False


def collect(label, host):
    out = {}

    def add(tool, severity, location, detail, allow_subdomains=False):
        if not on_host(location, host, allow_subdomains=allow_subdomains):
            return
        location = safe_url(location) if "://" in location else location
        detail = redact(detail)
        key = hashlib.sha256(f"{tool}|{location}|{detail}".encode()).hexdigest()[:6]
        out["F-" + key] = {"id": "F-" + key, "tool": tool, "severity": severity if severity in SEVERITY else "info",
                           "location": location[:300], "detail": detail}

    runs, target = f"runs/{label}/*", f"targets/{label}"

    for path in files(f"{runs}/dalfox/output/dalfox_results.txt"):
        for line in lines(path):
            match = URL.search(line)
            if match and "[POC]" in line:
                add("dalfox", "high", match.group(0), "XSS proof of concept reported: " + line.split("http")[0])

    for tool, marker in (("xsstrike", r"(?i)(payload:|vulnerable)"),
                         ("sstimap", r"(?i)(injection point|^\s*(parameter|engine|technique):|confirmed)")):
        for path in files(f"{runs}/{tool}/output/run_log.txt"):
            url, hits = "", []
            for line in lines(path) + ["---- [end] ----"]:
                if line.startswith("---- ["):
                    if url and hits:
                        add(tool, "high", url, "Scanner reported: " + "; ".join(hits[:4]))
                    match, hits = URL.search(line), []
                    url = match.group(0) if match else ""
                elif re.search(marker, line) and not re.search(r"(?i)\b(not|no)\b", line):
                    hits.append(line.strip())

    for path in files(f"{target}/**/*nuclei*", f"{runs}/recon/*nuclei*"):
        for line in lines(path):
            match = re.match(r"\[([^\]]+)\] \[[^\]]+\] \[(\w+)\] (\S+)", line)
            if match:
                add("nuclei", match.group(2).lower(), match.group(3), match.group(1))

    for path in files(f"{target}/loot/ffuf/*.json"):
        for hit in (load_json(path) or {}).get("results", [])[:200]:
            add("ffuf", "info", str(hit.get("url", "")), f"status {hit.get('status')}, {hit.get('length')} bytes")

    for path in files(f"{target}/loot/nmap/scan.grep"):
        for line in lines(path):
            match = re.match(r"Host: (\S+) \(([^)]*)\).*Ports: (.*)", line)
            if match:
                for port in match.group(3).split(","):
                    f = port.strip().split("/")
                    if len(f) > 4 and f[1] == "open":
                        add("nmap", "info", match.group(2) or match.group(1), f"open {f[0]}/{f[2]} {f[4]}")

    for path in files(f"{runs}/naabu/naabu.txt"):
        for line in lines(path):
            add("naabu", "info", line.strip(), "open port")

    for path in files(f"{runs}/corsy/corsy.json"):
        for url, item in (load_json(path) or {}).items():
            if isinstance(item, dict):
                add("corsy", str(item.get("severity", "medium")).lower(), url, f"CORS: {item.get('class')}")

    for path in files(f"{runs}/tls/testssl.json"):
        data = load_json(path)
        for item in data if isinstance(data, list) else []:
            sev = str(item.get("severity", "")).lower()
            if sev in ("low", "medium", "high", "critical"):
                add("testssl", sev, str(item.get("ip", "")).split("/")[0], f"{item.get('id')}: {item.get('finding')}")

    for path in files(f"{runs}/wafw00f/wafw00f.txt"):
        for line in lines(path):
            match = URL.search(line)
            if match:
                add("wafw00f", "info", match.group(0), line.replace(match.group(0), "").strip())

    for path in files(f"{runs}/wpscan/output/wpscan.json"):
        data = load_json(path) or {}
        url = str(data.get("target_url", ""))
        components = [data.get("version")] + [data.get("main_theme")] + list((data.get("plugins") or {}).values())
        for item in components:
            for vuln in (item or {}).get("vulnerabilities", []):
                add("wpscan", "medium", url, "Version-based match: " + str(vuln.get("title")))

    # Recon inventory is context, not a vulnerability claim.
    for path in files(f"{target}/recon/subs.txt"):
        for raw in lines(path)[:1000]:
            value = raw.strip()
            if value and "://" not in value and not any(ch.isspace() for ch in value):
                add("subdomain", "candidate", value, "In-scope subdomain discovered.", allow_subdomains=True)

    for path in files(f"{target}/recon/live.txt"):
        for raw in lines(path)[:1000]:
            value = raw.strip()
            if value:
                add("httpx", "info", value, "Live HTTP endpoint verified in live.txt.", allow_subdomains=True)

    for path in files(f"{target}/recon/httpx_full.txt"):
        for raw in lines(path)[:1000]:
            line = raw.strip()
            match = URL.match(line)
            if not match:
                continue
            fields = re.findall(r"\[([^\]]*)\]", line[match.end():])
            status = next((x.strip() for x in fields if re.fullmatch(r"\d{3}", x.strip())), "")
            title = tech = ""
            if status:
                pos = next(i for i, x in enumerate(fields) if x.strip() == status)
                title = fields[pos + 1].strip() if pos + 1 < len(fields) else ""
                tech = ", ".join(x.strip() for x in fields[pos + 2:] if x.strip())
            detail = "; ".join(x for x in (
                f"HTTP status {status}" if status else "",
                f"title: {title}" if title else "",
                f"technology: {tech}" if tech else "",
            ) if x) or "HTTP response recorded by httpx."
            add("httpx", "info", match.group(0), detail, allow_subdomains=True)

    for path in files(f"{target}/recon/gf_*.txt"):
        for line in lines(path)[:200]:
            add("recon", "candidate", line.strip(), f"URL pattern match only ({path.stem[3:]}), not tested")

    # Nikto observations are candidates, not verified vulnerabilities. The
    # scanner's descriptive output is retained as low-confidence evidence only.
    for path in files(f"{runs}/nikto/output/nikto.txt"):
        count = 0
        for line in lines(path):
            line = line.strip()
            if not line.startswith("+") or count >= 100:
                continue
            match = re.match(r"^\\+\\s+(/[^\\s:]*)(?::\\s*(.*))?$", line)
            if match:
                location = f"https://{host}{match.group(1) or '/'}"
                detail = match.group(2) or line.lstrip("+ ").strip()
            else:
                location = f"https://{host}/"
                detail = line.lstrip("+ ").strip()
            if detail:
                add("nikto", "candidate", location, "Nikto observation (verify manually): " + detail)
                count += 1

    return dict(sorted(out.items(), key=lambda kv: SEVERITY[kv[1]["severity"]]))
