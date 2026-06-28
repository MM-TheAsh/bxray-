# burp-recon

A single-file Python toolkit for client-side recon during authorized bug bounty engagements. Feed it a Burp Suite XML export and it produces structured reports across six analysis phases.

> **⚠️ Authorized use only.** Only run this against targets you have explicit permission to test.

---

## What it does

| Phase | What it checks |
|-------|---------------|
| 1 – Parse | Decodes Burp XML, extracts JS/HTML files, builds a manifest |
| 2 – JS static | Scans JS bundles for sinks, sources, postMessage, CSPT patterns, prototype pollution |
| 3 – Wire | CORS misconfigs, insecure cookie flags, JWT payloads, sensitive data in responses, error/stack trace leaks |
| 4 – Endpoints | Extracts hidden API endpoints from JS bundle strings |
| 5 – Report | Writes `vulnerabilities.md` and `endpoints.md` |
| 6 – Parameters | Maps query/body/header params per endpoint + JS-extracted param names |

---

## Requirements

Python 3.8+ — **stdlib only**, no pip installs needed.

---

## Usage

```bash
python3 recon.py <burp_export.xml> <output_dir>
```

**Examples:**

```bash
python3 recon.py export.xml ./out
python3 recon.py ~/targets/testla.xml /tmp/recon
```

**Help:**

```bash
python3 recon.py --help
```

---

## Output

```
output_dir/
├── manifest.txt          # index: idx, method, status, mime, size, url
├── vulnerabilities.md    # findings grouped by category
├── endpoints.md          # endpoints from traffic + JS bundles
├── parameters.md         # params per endpoint + JS-extracted names
├── js/                   # extracted JS files (named <idx>_<filename>.js)
└── html/                 # extracted HTML files
```

### Vulnerability categories

- **CORS Misconfiguration** — `Access-Control-Allow-Origin: *`
- **Insecure Cookie Flags** — missing `HttpOnly`, `Secure`, `SameSite`
- **JWT / Token Analysis** — decoded payloads from `Authorization: Bearer` headers
- **SINK Findings** — `innerHTML`, `eval`, `document.write`, `location.href`, etc.
- **SOURCE Findings** — `$route.query`, `location.search`, `localStorage`, etc.
- **POSTMESSAGE Findings** — `addEventListener('message')`, `postMessage`
- **CSPT Findings** — axios/fetch calls with path concatenation, low `encodeURIComponent` usage
- **PROTO_POLLUTION Findings** — `__proto__`, `deepMerge`, dynamic key assignment
- **Sensitive Data in Responses** — `national_code`, `iban`, `card_number`, `access_token`, etc.
- **Error / Stack Trace Exposure** — `SQLSTATE`, `/var/www`, `Fatal error`, etc.
- **Security Headers Coverage** — CSP, HSTS, X-Frame-Options, and more, with % coverage

---

## How to export from Burp

1. In Burp Suite, go to **Proxy → HTTP history**
2. Select the requests you want to analyze (Ctrl+A for all)
3. Right-click → **Save items** → save as XML
4. Pass the XML file to this script

---

## Limitations

- JS analysis is regex-based — expect false positives in minified bundles
- CORS check only flags `*`; reflected-origin misconfigs require manual review
- JWT decoding is for inspection only, no signature verification or attack generation
- Does not make any network requests

---

## License

MIT
