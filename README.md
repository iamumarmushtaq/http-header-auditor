# http-header-auditor

[![CI](https://github.com/iamumarmushtaq/http-header-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/http-header-auditor/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/http-header-auditor/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/http-header-auditor) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Grade HTTP response headers for CSP, HSTS, framing and other hardening rules.**

Feed it the headers you saved with `curl -sI`, or let it send a single HEAD request to a site you own, and it grades the response from A to F with a short reason for every point lost. Handy as a CI gate after a deploy, or to show a client exactly which header to add.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 http_header_auditor.py examples/weak.txt
```

More ways to use it:

```bash
curl -sI https://your-site.example > headers.txt
python3 http_header_auditor.py headers.txt
python3 http_header_auditor.py --url https://your-site.example --min-grade B
python3 http_header_auditor.py - --json < headers.txt
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/http-header-auditor` and run `http-header-auditor`.

## Sample output

```console
$ python3 http_header_auditor.py examples/weak.txt
[WARN] CSP allows 'unsafe-inline' scripts
[WARN] HSTS max-age is 3600s, below 6 months (15552000s)
[FAIL] No frame-ancestors or X-Frame-Options: page can be framed (clickjacking)
[FAIL] X-Content-Type-Options: nosniff is missing
[WARN] Referrer-Policy is missing
[WARN] Permissions-Policy is missing
[WARN] Server reveals a version: nginx/1.18.0
[WARN] X-Powered-By reveals a version: PHP/7.4.3
[WARN] Cookie session missing: secure, httponly, samesite

Grade F (30/100)
```

```console
$ python3 http_header_auditor.py examples/hardened.txt
[PASS] Content-Security-Policy is set
[PASS] HSTS max-age 63072000s with includeSubDomains
[PASS] CSP frame-ancestors 'none'
[PASS] X-Content-Type-Options nosniff
[PASS] Referrer-Policy strict-origin-when-cross-origin
[PASS] Permissions-Policy is set

Grade A (100/100)
```

## What it checks

- `Content-Security-Policy`: present, has `default-src`, no `'unsafe-inline'` without a nonce, no `'unsafe-eval'`, no `*` script host
- `Strict-Transport-Security`: at least 6 months and `includeSubDomains`
- Clickjacking: CSP `frame-ancestors` or `X-Frame-Options` DENY / SAMEORIGIN
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy` that does not leak full URLs, and `Permissions-Policy`
- Version leaks in `Server`, `X-Powered-By`, `X-AspNet-Version`
- Cookies without `Secure`, `HttpOnly` or `SameSite`

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Grade is at or above `--min-grade` |
| `1` | Grade is below `--min-grade` |
| `2` | Could not read the file or reach the URL |

## Scope

`--url` sends exactly one HEAD request. Only point it at sites you own or have permission to test.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
