"""http-header-auditor: grade HTTP response headers for CSP, HSTS, framing and other hardening rules."""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request

__version__ = "0.1.0"

SIX_MONTHS = 15_552_000


def parse_headers(text: str) -> dict[str, str]:
    """Parse raw header text (e.g. `curl -sI` output). Later status blocks win (redirects)."""
    headers: dict[str, str] = {}
    for line in text.splitlines():
        line = line.rstrip("\r")
        if line.upper().startswith("HTTP/"):
            headers = {}
            continue
        if ":" not in line or line[:1].isspace():
            continue
        name, value = line.split(":", 1)
        key = name.strip().lower()
        value = value.strip()
        headers[key] = f"{headers[key]}, {value}" if key in headers and key != "set-cookie" else value
    return headers


def _directives(csp: str) -> dict[str, str]:
    out = {}
    for part in csp.split(";"):
        bits = part.strip().split(None, 1)
        if bits:
            out[bits[0].lower()] = bits[1] if len(bits) > 1 else ""
    return out


def check(headers: dict[str, str]) -> list[dict]:
    """Return a list of findings: {id, level (pass|warn|fail), weight, message}."""
    f = []

    def add(fid, level, weight, msg):
        f.append({"id": fid, "level": level, "weight": weight, "message": msg})

    csp = headers.get("content-security-policy")
    if not csp:
        add("csp", "fail", 25, "Content-Security-Policy is missing")
    else:
        d = _directives(csp)
        script = d.get("script-src", d.get("default-src", ""))
        if "default-src" not in d:
            add("csp", "warn", 10, "CSP has no default-src fallback")
        elif "'unsafe-inline'" in script and "'nonce-" not in script and "'strict-dynamic'" not in script:
            add("csp", "warn", 10, "CSP allows 'unsafe-inline' scripts")
        elif "'unsafe-eval'" in script:
            add("csp", "warn", 5, "CSP allows 'unsafe-eval'")
        elif "*" in script.split():
            add("csp", "warn", 10, "CSP allows scripts from any host (*)")
        else:
            add("csp", "pass", 0, "Content-Security-Policy is set")

    hsts = headers.get("strict-transport-security")
    if not hsts:
        add("hsts", "fail", 20, "Strict-Transport-Security is missing")
    else:
        m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
        age = int(m.group(1)) if m else 0
        if age < SIX_MONTHS:
            add("hsts", "warn", 10, f"HSTS max-age is {age}s, below 6 months ({SIX_MONTHS}s)")
        elif "includesubdomains" not in hsts.lower():
            add("hsts", "warn", 3, "HSTS does not includeSubDomains")
        else:
            add("hsts", "pass", 0, f"HSTS max-age {age}s with includeSubDomains")

    xfo = headers.get("x-frame-options", "").upper()
    fa = _directives(csp or "").get("frame-ancestors")
    if fa is not None:
        add("framing", "pass", 0, f"CSP frame-ancestors {fa or '(empty)'}")
    elif xfo in ("DENY", "SAMEORIGIN"):
        add("framing", "pass", 0, f"X-Frame-Options {xfo}")
    else:
        add("framing", "fail", 15, "No frame-ancestors or X-Frame-Options: page can be framed (clickjacking)")

    if headers.get("x-content-type-options", "").lower() == "nosniff":
        add("nosniff", "pass", 0, "X-Content-Type-Options nosniff")
    else:
        add("nosniff", "fail", 10, "X-Content-Type-Options: nosniff is missing")

    rp = headers.get("referrer-policy", "").lower()
    if not rp:
        add("referrer", "warn", 5, "Referrer-Policy is missing")
    elif "unsafe-url" in rp or rp == "no-referrer-when-downgrade":
        add("referrer", "warn", 5, f"Referrer-Policy '{rp}' leaks full URLs")
    else:
        add("referrer", "pass", 0, f"Referrer-Policy {rp}")

    if headers.get("permissions-policy"):
        add("permissions", "pass", 0, "Permissions-Policy is set")
    else:
        add("permissions", "warn", 5, "Permissions-Policy is missing")

    for leak in ("server", "x-powered-by", "x-aspnet-version"):
        value = headers.get(leak, "")
        if re.search(r"\d", value):
            add("leak", "warn", 5, f"{leak.title()} reveals a version: {value}")

    for cookie in [v for k, v in headers.items() if k == "set-cookie"]:
        low = cookie.lower()
        name = cookie.split("=", 1)[0]
        missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in low]
        if missing:
            add("cookie", "warn", 5, f"Cookie {name} missing: {', '.join(missing)}")
    return f


def grade(findings: list[dict]) -> tuple[int, str]:
    score = max(0, 100 - sum(x["weight"] for x in findings))
    for cutoff, letter in ((90, "A"), (75, "B"), (60, "C"), (45, "D")):
        if score >= cutoff:
            return score, letter
    return score, "F"


def fetch(url: str, timeout: float = 10.0) -> dict[str, str]:
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError("URL must start with http:// or https://")
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": f"http-header-auditor/{__version__}"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - scheme checked above
        return {k.lower(): v for k, v in resp.headers.items()}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="http-header-auditor", description=__doc__)
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("file", nargs="?", help="saved response headers, or - for stdin")
    src.add_argument("--url", help="send one HEAD request to a site you own or are allowed to test")
    p.add_argument("--min-grade", default="C", choices="ABCDF", help="exit 1 below this grade (default C)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    try:
        if a.url:
            headers = fetch(a.url)
        else:
            text = sys.stdin.read() if a.file == "-" else open(a.file, encoding="utf-8").read()
            headers = parse_headers(text)
    except (OSError, ValueError) as exc:
        print(f"http-header-auditor: {exc}", file=sys.stderr)
        return 2
    findings = check(headers)
    score, letter = grade(findings)
    if a.json:
        print(json.dumps({"grade": letter, "score": score, "findings": findings}, indent=2))
    else:
        icon = {"pass": "PASS", "warn": "WARN", "fail": "FAIL"}
        for x in findings:
            print(f"[{icon[x['level']]}] {x['message']}")
        print(f"\nGrade {letter} ({score}/100)")
    return 0 if "ABCDF".index(letter) <= "ABCDF".index(a.min_grade) else 1


if __name__ == "__main__":
    raise SystemExit(main())
