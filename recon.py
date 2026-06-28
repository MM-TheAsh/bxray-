#!/usr/bin/env python3
"""
Client-Side Recon Toolkit
For authorized bug bounty / security testing only.

Parses a Burp Suite XML export and produces:
  - manifest.txt          : index of all captured requests
  - vulnerabilities.md    : CORS, cookies, JWT, JS sinks/sources, sensitive data, error leaks
  - endpoints.md          : endpoints from traffic + JS bundle discovery
  - parameters.md         : query/body/header params per endpoint + JS-extracted params
  - js/                   : saved JS files
  - html/                 : saved HTML files
"""

import argparse
import base64
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from urllib.parse import urlparse

# ─── Config ───────────────────────────────────────────────────────────────────

SINK_PATTERNS = [
    r'\.innerHTML\s*=',
    r'outerHTML\s*=',
    r'insertAdjacentHTML',
    r'document\.write\(',
    r'\beval\(',
    r'new Function\(',
    r'execScript\(',
    r'domProps.*innerHTML',
    r'location\.href\s*=',
    r'location\.assign\(',
    r'location\.replace\(',
    r'window\.open\(',
    r'v-html',
]

SOURCE_PATTERNS = [
    r'\$route\.(query|params)',
    r'location\.(search|hash)',
    r'document\.cookie',
    r'localStorage',
    r'sessionStorage',
    r'URLSearchParams',
    r'window\.name',
    r'document\.referrer',
]

POSTMESSAGE_PATTERNS = [
    r'addEventListener\(["\']message["\']',
    r'\.onmessage\s*=',
    r'postMessage\(',
]

CSPT_PATTERNS = [
    r'axios',
    r'\$axios',
    r'\.get\(',
    r'\.post\(',
    r'concat\(',
    r'"/api/',
    r'`\$\{.*\}/\$\{',
]

PROTO_PATTERNS = [
    r'__proto__',
    r'deepMerge',
    r'defaultsDeep',
    r'mergeOptions',
    r'isPlainObject',
    r'\[key\]\s*=',
    r'\[prop\]\s*=',
]

SENSITIVE_PATTERNS = [
    r'national_code',
    r'"mobile"',
    r'"email"',
    r'sheba',
    r'iban',
    r'card_number',
    r'balance',
    r'password',
    r'access_token',
]

ERROR_PATTERNS = [
    r'SQLSTATE',
    r'/var/www',
    r'vendor/',
    r'Fatal error',
    r'\.php on line',
    r'Stack trace',
    r'Uncaught Exception',
]

SECURITY_HEADERS = [
    'content-security-policy',
    'strict-transport-security',
    'x-frame-options',
    'x-content-type-options',
    'referrer-policy',
    'permissions-policy',
    'access-control-allow-origin',
    'access-control-allow-credentials',
]

# ─── Helpers ──────────────────────────────────────────────────────────────────

def decode_element(el):
    """Decode a Burp XML element, handling base64 and plain text."""
    if el is None:
        return b''
    t = el.text or ''
    try:
        return base64.b64decode(t) if el.get('base64') == 'true' else t.encode()
    except Exception:
        return t.encode()


def split_http(raw):
    """Split raw HTTP bytes into (header_str, body_bytes).

    Falls back to ('', raw) if the header/body separator is absent rather
    than silently passing garbage bytes as the body.
    """
    if not raw:
        return '', b''
    sep = raw.find(b'\r\n\r\n')
    if sep >= 0:
        return raw[:sep].decode(errors='replace'), raw[sep + 4:]
    # No separator found — treat everything as body, no headers
    return '', raw


def parse_headers(header_str):
    """Parse HTTP header block into a lowercase dict."""
    headers = {}
    if not header_str:
        return headers
    for line in header_str.split('\r\n')[1:]:
        if ':' in line:
            k, _, v = line.partition(':')
            headers[k.strip().lower()] = v.strip()
    return headers


def safe_filename(url_path, idx, ext):
    """Build a safe filename from a URL path.

    Uses only the basename and strips non-alphanumeric chars to prevent
    path traversal or collisions on case-insensitive filesystems.
    """
    basename = os.path.basename(url_path) or 'file'
    # Strip everything except word chars, dots, and hyphens
    basename = re.sub(r'[^\w.\-]', '_', basename)
    # Ensure we don't accidentally get a dotfile or empty name
    basename = basename.lstrip('.') or 'file'
    return f"{idx}_{basename}{ext}"


def decode_jwt(token):
    """Decode a JWT payload without verifying signature."""
    try:
        parts = token.split('.')
        if len(parts) != 3:
            return None
        padding = 4 - len(parts[1]) % 4
        payload = base64.b64decode(parts[1] + '=' * padding)
        return json.loads(payload)
    except Exception:
        return None


def grep_file(filepath, patterns, label):
    """Search a file for regex patterns and return structured findings."""
    findings = []
    try:
        with open(filepath, 'r', errors='replace') as fh:
            for i, line in enumerate(fh, 1):
                for pat in patterns:
                    if re.search(pat, line, re.IGNORECASE):
                        findings.append({
                            'file': os.path.basename(filepath),
                            'line': i,
                            'pattern': pat,
                            'content': line.strip()[:200],
                            'label': label,
                        })
    except OSError:
        pass
    return findings

# ─── Phase 1: Parse Burp Export ───────────────────────────────────────────────

def parse_burp(filepath, outdir):
    print(f"\n[*] Parsing Burp export: {filepath}")

    tree = ET.parse(filepath)
    root = tree.getroot()

    # Burp exports use <items> as root; warn if it looks wrong
    if root.tag != 'items':
        print(f"[!] Warning: root tag is <{root.tag}>, expected <items>. "
              "This may not be a standard Burp XML export.")

    items = root.findall('item')
    print(f"[*] Found {len(items)} items")

    js_dir    = os.path.join(outdir, 'js')
    html_dir  = os.path.join(outdir, 'html')
    other_dir = os.path.join(outdir, 'other')
    for d in (js_dir, html_dir, other_dir):
        os.makedirs(d, exist_ok=True)

    manifest  = []
    responses = []
    js_files  = []

    for idx, item in enumerate(items):
        url    = (item.findtext('url')    or '').strip()
        method = (item.findtext('method') or '').strip()
        status = (item.findtext('status') or '').strip()
        mime   = (item.findtext('mimetype') or '').strip()

        resp_raw = decode_element(item.find('response'))
        req_raw  = decode_element(item.find('request'))

        resp_head, resp_body = split_http(resp_raw)
        req_head,  req_body  = split_http(req_raw)

        manifest.append(f"{idx}\t{method}\t{status}\t{mime}\t{len(resp_body)}\t{url}")
        responses.append({
            'idx':          idx,
            'url':          url,
            'method':       method,
            'status':       status,
            'mime':         mime,
            'resp_headers': parse_headers(resp_head),
            'resp_body':    resp_body,
            'req_headers':  parse_headers(req_head),
            'req_body':     req_body,
        })

        url_path = urlparse(url).path or ''

        if 'javascript' in mime or url_path.endswith('.js'):
            fname = os.path.join(js_dir, safe_filename(url_path, idx, '.js'))
            with open(fname, 'wb') as fh:
                fh.write(resp_body)
            js_files.append(fname)

        elif 'html' in mime:
            fname = os.path.join(html_dir, f"{idx}.html")
            with open(fname, 'wb') as fh:
                fh.write(resp_body)

    manifest_path = os.path.join(outdir, 'manifest.txt')
    with open(manifest_path, 'w') as fh:
        fh.write('\n'.join(manifest))
    print(f"[+] Manifest saved: {manifest_path}")

    return responses, js_files

# ─── Phase 2: Static JS Analysis ──────────────────────────────────────────────

def analyze_js(js_files, outdir):
    print(f"\n[*] Analyzing {len(js_files)} JS files...")
    all_findings = []

    for filepath in js_files:
        all_findings += grep_file(filepath, SINK_PATTERNS,       'SINK')
        all_findings += grep_file(filepath, SOURCE_PATTERNS,     'SOURCE')
        all_findings += grep_file(filepath, POSTMESSAGE_PATTERNS,'POSTMESSAGE')
        all_findings += grep_file(filepath, CSPT_PATTERNS,       'CSPT')
        all_findings += grep_file(filepath, PROTO_PATTERNS,      'PROTO_POLLUTION')

        try:
            content = open(filepath, errors='replace').read()
            count = content.count('encodeURIComponent')
            size  = len(content)
            if size > 100_000 and count < 5:
                all_findings.append({
                    'file':    os.path.basename(filepath),
                    'line':    0,
                    'pattern': 'encodeURIComponent',
                    'content': f'Only {count} uses in {size}-byte file — CSPT risk',
                    'label':   'CSPT_ENCODING',
                })
        except OSError:
            pass

    return all_findings

# ─── Phase 3: Wire-Level Analysis ─────────────────────────────────────────────

def analyze_wire(responses, outdir):
    print(f"\n[*] Wire-level analysis on {len(responses)} responses...")

    header_counts = Counter()
    cors_issues   = []
    cookie_issues = []
    jwt_findings  = []
    sensitive_hits= []
    error_hits    = []
    endpoints     = set()

    for r in responses:
        parsed = urlparse(r['url'])
        endpoints.add(f"{r['method']}\t{parsed.scheme}://{parsed.netloc}{parsed.path}")

        hdrs = r['resp_headers']

        for h in SECURITY_HEADERS:
            if h in hdrs:
                header_counts[h] += 1

        acao = hdrs.get('access-control-allow-origin', '')
        acac = hdrs.get('access-control-allow-credentials', '')
        if acao == '*':
            cors_issues.append({'url': r['url'], 'acao': acao, 'acac': acac})

        cookie = hdrs.get('set-cookie', '')
        if cookie:
            missing = [flag for flag in ('HttpOnly', 'Secure', 'SameSite')
                       if flag.lower() not in cookie.lower()]
            if missing:
                cookie_issues.append({
                    'url':     r['url'],
                    'cookie':  cookie[:100],
                    'missing': missing,
                })

        auth = r['req_headers'].get('authorization', '')
        if auth.startswith('Bearer '):
            payload = decode_jwt(auth[7:])
            if payload and payload not in [j['payload'] for j in jwt_findings]:
                jwt_findings.append({'url': r['url'], 'payload': payload})

        body_str = r['resp_body'].decode(errors='replace')

        for pat in SENSITIVE_PATTERNS:
            if re.search(pat, body_str, re.IGNORECASE):
                sensitive_hits.append({'url': r['url'], 'pattern': pat})
                break

        for pat in ERROR_PATTERNS:
            if re.search(pat, body_str, re.IGNORECASE):
                error_hits.append({
                    'url':     r['url'],
                    'pattern': pat,
                    'snippet': body_str[:200],
                })
                break

    return {
        'header_counts': header_counts,
        'total':         len(responses),
        'cors_issues':   cors_issues,
        'cookie_issues': cookie_issues,
        'jwt_findings':  jwt_findings,
        'sensitive_hits':sensitive_hits,
        'error_hits':    error_hits,
        'endpoints':     sorted(endpoints),
    }

# ─── Phase 4: Endpoint Discovery from JS ──────────────────────────────────────

def extract_endpoints_from_js(js_files):
    print(f"\n[*] Extracting endpoints from JS bundles...")
    endpoints = set()
    patterns = [
        r'"(v1/[a-zA-Z0-9_./{}:\-]+)"',
        r'"(/api/v[0-9]/[a-zA-Z0-9_./{}:\-]+)"',
        r'`([a-zA-Z0-9_./{}:\-]*/api/[a-zA-Z0-9_./{}:\-]+)`',
    ]
    for filepath in js_files:
        try:
            content = open(filepath, errors='replace').read()
            for pat in patterns:
                endpoints.update(re.findall(pat, content))
        except OSError:
            pass
    return sorted(endpoints)

# ─── Phase 5: Report Generation ───────────────────────────────────────────────

def write_report(js_findings, wire_data, js_endpoints, outdir):
    print(f"\n[*] Writing reports...")

    vuln_path = os.path.join(outdir, 'vulnerabilities.md')
    with open(vuln_path, 'w', encoding='utf-8') as f:
        f.write("# Vulnerability Report\n\n")

        if wire_data['cors_issues']:
            f.write("## CORS Misconfiguration\n**Severity:** Medium\n\n")
            for c in wire_data['cors_issues'][:5]:
                f.write(f"- `{c['url']}` → `ACAO: {c['acao']}` / `ACAC: {c['acac']}`\n")
            f.write("\n")

        if wire_data['cookie_issues']:
            f.write("## Insecure Cookie Flags\n**Severity:** Medium\n\n")
            for c in wire_data['cookie_issues'][:5]:
                f.write(f"- `{c['url']}` missing: {', '.join(c['missing'])}\n")
            f.write("\n")

        if wire_data['jwt_findings']:
            f.write("## JWT / Token Analysis\n\n")
            for j in wire_data['jwt_findings'][:3]:
                f.write(f"- URL: `{j['url']}`\n  Payload: `{json.dumps(j['payload'])}`\n")
            f.write("\n")

        by_label = {}
        for finding in js_findings:
            by_label.setdefault(finding['label'], []).append(finding)

        for label, hits in by_label.items():
            f.write(f"## {label} Findings ({len(hits)} hits)\n\n")
            for hit in hits[:10]:
                f.write(f"- **{hit['file']}:{hit['line']}** `{hit['pattern']}`\n"
                        f"  `{hit['content']}`\n")
            if len(hits) > 10:
                f.write(f"  … and {len(hits) - 10} more\n")
            f.write("\n")

        if wire_data['sensitive_hits']:
            f.write("## Sensitive Data in Responses\n\n")
            for h in wire_data['sensitive_hits'][:10]:
                f.write(f"- `{h['url']}` matched `{h['pattern']}`\n")
            f.write("\n")

        if wire_data['error_hits']:
            f.write("## Error / Stack Trace Exposure\n\n")
            for h in wire_data['error_hits'][:5]:
                f.write(f"- `{h['url']}` matched `{h['pattern']}`\n")
            f.write("\n")

        f.write("## Security Headers Coverage\n\n")
        total = wire_data['total']
        for h in SECURITY_HEADERS:
            count = wire_data['header_counts'].get(h, 0)
            pct   = round(count / total * 100) if total else 0
            icon  = "✅" if pct > 80 else "⚠️" if pct > 20 else "❌"
            f.write(f"- {icon} `{h}`: {count}/{total} responses ({pct}%)\n")

    ep_path = os.path.join(outdir, 'endpoints.md')
    with open(ep_path, 'w', encoding='utf-8') as f:
        f.write("# Endpoints\n\n## From captured traffic\n\n")
        for ep in wire_data['endpoints']:
            f.write(f"- `{ep}`\n")
        f.write("\n## From JS bundles (not captured)\n\n")
        for ep in js_endpoints:
            f.write(f"- `{ep}`\n")

    print(f"[+] vulnerabilities.md → {vuln_path}")
    print(f"[+] endpoints.md       → {ep_path}")

# ─── Phase 6: Parameter Extractor ─────────────────────────────────────────────

def extract_parameters(responses, js_files):
    print(f"\n[*] Extracting parameters...")

    params = {}

    for r in responses:
        parsed   = urlparse(r['url'])
        endpoint = f"{r['method']} {parsed.path}"

        if endpoint not in params:
            params[endpoint] = {
                'query':   set(),
                'body':    set(),
                'headers': set(),
                'url':     r['url'],
            }

        if parsed.query:
            for param in parsed.query.split('&'):
                key = param.split('=')[0]
                if key:
                    params[endpoint]['query'].add(key)

        # Decode body once, then try JSON then form-encoded
        try:
            body = r['req_body'].decode(errors='replace')
        except Exception:
            body = ''

        if body.strip().startswith('{'):
            try:
                obj = json.loads(body)
                params[endpoint]['body'].update(obj.keys())
            except (json.JSONDecodeError, AttributeError):
                pass
        elif body:
            for param in body.split('&'):
                key = param.split('=')[0]
                if key and len(key) < 50:
                    params[endpoint]['body'].add(key)

        interesting = [
            'x-forwarded-for', 'x-real-ip', 'referer', 'origin',
            'x-requested-with', 'x-api-key', 'x-token', 'x-user-id',
        ]
        for h in interesting:
            if h in r['req_headers']:
                params[endpoint]['headers'].add(h)

    js_params = set()
    param_patterns = [
        r'params\[["\']([\w_-]+)["\']\]',
        r'query\[["\']([\w_-]+)["\']\]',
        r'\$route\.query\.([\w_-]+)',
        r'\$route\.params\.([\w_-]+)',
        r'data\(\)\s*\{[^}]*?([\w_]+)\s*:',
        r'"([\w_-]{2,30})":\s*(?:null|""|0|false|\[\]|\{\})',
    ]
    for filepath in js_files:
        try:
            content = open(filepath, errors='replace').read()
            for pat in param_patterns:
                for match in re.findall(pat, content):
                    if len(match) > 1 and not match.startswith('_'):
                        js_params.add(match)
        except OSError:
            pass

    return params, js_params


def write_params_report(params, js_params, outdir):
    path = os.path.join(outdir, 'parameters.md')
    with open(path, 'w', encoding='utf-8') as f:
        f.write("# Parameter Report\n\n## Parameters by Endpoint\n\n")
        for endpoint, data in sorted(params.items()):
            if not any([data['query'], data['body'], data['headers']]):
                continue
            f.write(f"### `{endpoint}`\nURL: `{data['url']}`\n\n")
            if data['query']:
                f.write(f"**Query params:** `{'`, `'.join(sorted(data['query']))}`\n\n")
            if data['body']:
                f.write(f"**Body params:** `{'`, `'.join(sorted(data['body']))}`\n\n")
            if data['headers']:
                f.write(f"**Interesting headers:** `{'`, `'.join(sorted(data['headers']))}`\n\n")

        f.write("## Parameters from JS Bundles\n\n")
        f.write(", ".join(f"`{p}`" for p in sorted(js_params)) + "\n")

    print(f"[+] parameters.md → {path}")

# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Client-Side Recon Toolkit — for authorized bug bounty / security testing only.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 recon.py burp_export.xml ./output
  python3 recon.py ~/targets/app.xml /tmp/recon_out

Output files:
  manifest.txt        index of all captured items
  vulnerabilities.md  CORS, cookies, JS sinks/sources, sensitive data, errors
  endpoints.md        endpoints from traffic + JS bundles
  parameters.md       query/body/header params per endpoint
  js/                 extracted JS files
  html/               extracted HTML files
        """,
    )
    parser.add_argument('burp_export', help="Path to Burp Suite XML export file")
    parser.add_argument('output_dir',  help="Directory to write output files")
    args = parser.parse_args()

    if not os.path.isfile(args.burp_export):
        print(f"[!] File not found: {args.burp_export}", file=sys.stderr)
        sys.exit(1)

    os.makedirs(args.output_dir, exist_ok=True)

    responses, js_files = parse_burp(args.burp_export, args.output_dir)
    params, js_params   = extract_parameters(responses, js_files)
    write_params_report(params, js_params, args.output_dir)
    js_findings         = analyze_js(js_files, args.output_dir)
    wire_data           = analyze_wire(responses, args.output_dir)
    js_endpoints        = extract_endpoints_from_js(js_files)
    write_report(js_findings, wire_data, js_endpoints, args.output_dir)

    print(f"\n[+] Done.")
    print(f"    JS findings:     {len(js_findings)}")
    print(f"    CORS issues:     {len(wire_data['cors_issues'])}")
    print(f"    Cookie issues:   {len(wire_data['cookie_issues'])}")
    print(f"    Endpoints found: {len(wire_data['endpoints']) + len(js_endpoints)}")


if __name__ == '__main__':
    main()
