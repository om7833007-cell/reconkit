#!/usr/bin/env python3
"""
reconkit - an interactive, scope-guarded reconnaissance and scanning toolkit.

Passive-first: DNS, WHOIS and TLS inspection send no attack traffic.
Active modules (TCP port scan, path probing, subdomain brute force) refuse to
run until the operator has declared an authorized scope with `authorize`.

    ./reconkit.py                       interactive shell
    ./reconkit.py -a example.com        pre-authorize a scope, then shell
    ./reconkit.py -c "dns example.com"  run one command and exit

Only scan systems you own or have written permission to test.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import json
import os
import re
import shlex
import socket
import ssl
import sys
import time
from datetime import datetime, timezone
from html import unescape
from pathlib import Path
from urllib.parse import urljoin, urlsplit

VERSION = "0.1.0"
BASE_DIR = Path(__file__).resolve().parent
WORDLISTS = BASE_DIR / "wordlists"
REPORT_DIR = BASE_DIR / "reports"
USER_AGENT = f"reconkit/{VERSION}"

try:  # dnspython is the only dependency; A/AAAA fall back to getaddrinfo.
    import dns.exception
    import dns.resolver

    HAVE_DNSPYTHON = True
except ImportError:  # pragma: no cover - exercised only on bare installs
    HAVE_DNSPYTHON = False

try:  # the openai SDK is needed only by `brief`; the rest of the tool runs without it.
    import openai

    HAVE_OPENAI = True
except ImportError:  # pragma: no cover - exercised only on bare installs
    HAVE_OPENAI = False

TOP_PORTS = [
    (21, "ftp"), (22, "ssh"), (23, "telnet"), (25, "smtp"), (53, "dns"),
    (67, "dhcp"), (69, "tftp"), (80, "http"), (88, "kerberos"), (110, "pop3"),
    (111, "rpcbind"), (123, "ntp"), (135, "msrpc"), (137, "netbios-ns"),
    (139, "netbios-ssn"), (143, "imap"), (161, "snmp"), (389, "ldap"),
    (443, "https"), (445, "smb"), (465, "smtps"), (500, "isakmp"), (512, "exec"),
    (513, "login"), (514, "shell"), (587, "submission"), (623, "ipmi"),
    (636, "ldaps"), (873, "rsync"), (993, "imaps"), (995, "pop3s"),
    (1080, "socks"), (1433, "mssql"), (1521, "oracle"), (1723, "pptp"),
    (2049, "nfs"), (2375, "docker"), (2376, "docker-tls"), (3000, "dev-http"),
    (3306, "mysql"), (3389, "rdp"), (4443, "https-alt"), (5000, "dev-http"),
    (5432, "postgres"), (5601, "kibana"), (5672, "amqp"), (5900, "vnc"),
    (5984, "couchdb"), (6379, "redis"), (6443, "k8s-api"), (8000, "http-alt"),
    (8080, "http-proxy"), (8081, "http-alt"), (8443, "https-alt"),
    (8888, "http-alt"), (9000, "http-alt"), (9090, "prometheus"),
    (9200, "elasticsearch"), (9300, "elasticsearch"), (11211, "memcached"),
    (27017, "mongodb"),
]
SERVICE = dict(TOP_PORTS)
EXISTING_STATUS = {200, 204, 206, 301, 302, 303, 307, 308, 401, 403, 405}
SECURITY_HEADERS = [
    "strict-transport-security", "content-security-policy", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy",
]
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
FILE_EXT_RE = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js", ".ico")

# ---------------------------------------------------------------- output


_USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _paint(text, code):
    return f"\x1b[{code}m{text}\x1b[0m" if _USE_COLOR else str(text)


def bold(text):
    return _paint(text, "1")


def dim(text):
    return _paint(text, "2")


def good(text):
    return _paint(text, "32")


def warn(text):
    return _paint(text, "33")


def bad(text):
    return _paint(text, "31")


def title(text):
    return _paint(text, "36;1")


# ---------------------------------------------------------------- core types


class ReconError(Exception):
    """A recoverable failure that should be printed, not crashed on."""


class ScopeError(ReconError):
    """The requested target is outside the operator's authorized scope."""


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_host(value):
    """Accept 'https://user@Host.example:8443/x' or ' host ' -> 'host.example'."""
    value = (value or "").strip().lower()
    if not value:
        return ""
    if "://" in value:
        value = urlsplit(value).hostname or ""
    elif value.startswith("[") and "]" in value:
        value = value[1:value.index("]")]
    elif value.count(":") == 1:
        value = value.split(":", 1)[0]
    value = value.strip("[]").strip(".")
    if value.startswith("*."):
        value = value[2:]
    return value


class Scope:
    """The set of targets the operator declared they are allowed to test."""

    def __init__(self):
        self.entries: list[str] = []
        self.authorized_at: str | None = None

    def authorize(self, spec):
        added = []
        for raw in re.split(r"[,\s]+", spec.strip()):
            host = normalize_host(raw)
            if host and host not in self.entries:
                self.entries.append(host)
                added.append(host)
        if added:
            self.authorized_at = now_iso()
        return added

    def allows(self, host):
        host = normalize_host(host)
        if not host:
            return False
        return any(host == entry or host.endswith("." + entry) for entry in self.entries)


class Session:
    def __init__(self, timeout=5.0, threads=24):
        self.scope = Scope()
        self.timeout = timeout
        self.threads = threads
        self.results: list[dict] = []
        self.errors = 0  # non-interactive runs exit non-zero when this is set

    def add(self, kind, target, data):
        self.results.append({"kind": kind, "target": target, "at": now_iso(), "data": data})


def gate(session, target):
    """Every network module passes through here before it sends a packet."""
    if not session.scope.entries:
        raise ScopeError("no authorized scope yet - run: authorize <target>")
    if not session.scope.allows(target):
        raise ScopeError(
            f"{target} is outside the authorized scope ({', '.join(session.scope.entries)})"
        )


# ---------------------------------------------------------------- passive recon


def dns_records(domain, timeout=5.0):
    if not HAVE_DNSPYTHON:
        try:
            addresses = sorted({info[4][0] for info in socket.getaddrinfo(domain, None)})
        except OSError as exc:
            raise ReconError(f"{domain}: {exc}") from exc
        return {"A/AAAA": addresses} if addresses else {}

    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    records = {}
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"):
        try:
            answers = resolver.resolve(domain, rtype, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN as exc:
            raise ReconError(f"{domain}: domain does not exist") from exc
        except dns.exception.DNSException:
            continue
        if answers.rrset is None:
            continue
        records[rtype] = [_format_rr(rtype, r) for r in answers]
    return records


def _format_rr(rtype, record):
    if rtype == "MX":
        return f"{record.preference} {str(record.exchange).rstrip('.')}"
    if rtype == "TXT":
        return b"".join(record.strings).decode("utf-8", "replace")
    if rtype == "SOA":
        return f"{str(record.mname).rstrip('.')} serial={record.serial}"
    if rtype == "CAA":
        return f"{record.flags} {record.tag} {record.value.decode('utf-8', 'replace')}"
    return str(record).rstrip(".")


def whois_lookup(domain, timeout=8.0):
    """Minimal WHOIS client: query IANA, follow its referral, cap the response."""
    text = _whois_query("whois.iana.org", domain, timeout)
    referral = re.search(r"^(?:refer|whois):\s*(\S+)", text, re.I | re.M)
    if referral:
        follow = _whois_query(referral.group(1), domain, timeout)
        if len(follow) > len(text):
            text = follow
    if not text.strip():
        raise ReconError("WHOIS returned nothing")
    return text


def _whois_query(server, query, timeout):
    try:
        with socket.create_connection((server, 43), timeout=timeout) as sock:
            sock.sendall(f"{query}\r\n".encode())
            chunks, total = [], 0
            while total < 400_000:
                chunk = sock.recv(8192)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
    except OSError as exc:
        raise ReconError(f"WHOIS {server} failed: {exc}") from exc
    return b"".join(chunks).decode("utf-8", "replace")


WHOIS_FIELDS = [
    "Registrar:", "Creation Date:", "Registry Expiry Date:",
    "Registrar Registration Expiration Date:", "Updated Date:",
    "Registrant Organization:", "Registrant Country:", "Name Server:",
    "Domain Status:",
]


def summarize_whois(text):
    summary = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        label = key.strip()
        if label in WHOIS_FIELDS and value.strip():
            summary.setdefault(label, value.strip())
    return summary


def tls_info(host, port=443, timeout=5.0):
    info = {"host": host, "port": port, "verified": True}
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as tls:
                info["tls_version"] = tls.version()
                info["cipher"] = (tls.cipher() or ("", "", 0))[0]
                info.update(_cert_summary(tls.getpeercert()))
    except ssl.SSLCertVerificationError as exc:
        info["verified"] = False
        info["error"] = getattr(exc, "verify_message", None) or str(exc)
    except (OSError, ssl.SSLError) as exc:
        raise ReconError(f"TLS connect to {host}:{port} failed: {exc}") from exc
    return info


def _cert_summary(cert):
    if not cert:
        return {}
    names = dict(x[0] for x in cert.get("subject", ()))
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    summary = {
        "subject": names.get("commonName", ""),
        "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
        "not_before": cert.get("notBefore", ""),
        "not_after": cert.get("notAfter", ""),
        "sans": [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"][:25],
    }
    summary["expired"] = ssl.cert_time_to_seconds(cert.get("notAfter", "Jan 1 00:00:00 1970 GMT")) < time.time()
    return summary


# ---------------------------------------------------------------- HTTP


def http_request(url, timeout=5.0, max_redirects=5, max_bytes=200_000, allow_target=None):
    """Small HTTP client: no redirect following by urllib, so we can show the chain.

    Certificate verification is deliberately skipped here: a recon probe wants
    the headers even from a broken-TLS host. `tls` does the verified check.
    `allow_target`, when given, is asked about every redirect target; a redirect
    it rejects is returned instead of followed, so a probe cannot be bounced
    off-scope by a 302.
    """
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    chain, current = [], url if "://" in url else "https://" + url
    for _ in range(max_redirects + 1):
        parts = urlsplit(current)
        host, scheme = parts.hostname, parts.scheme or "https"
        if not host:
            raise ReconError(f"invalid URL: {current}")
        if scheme not in ("http", "https"):
            raise ReconError(f"unsupported scheme: {scheme}")
        try:
            port = parts.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise ReconError(f"invalid port in URL: {current}") from exc
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        chain.append(current)
        if scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        try:
            conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
            response = conn.getresponse()
            headers = {k.lower(): v for k, v in response.getheaders()}
            payload = response.read(max_bytes) if max_bytes else b""
            status, reason = response.status, response.reason
        except (OSError, http.client.HTTPException) as exc:
            raise ReconError(f"{current}: {exc}") from exc
        finally:
            conn.close()
        location = headers.get("location")
        if status in (301, 302, 303, 307, 308) and location:
            nxt = urljoin(current, location)
            if allow_target is None or allow_target(nxt):
                current = nxt
                continue
        charset = re.search(r"charset=([\w-]+)", headers.get("content-type", ""))
        try:
            body = payload.decode(charset.group(1) if charset else "utf-8", "replace")
        except LookupError:  # unknown charset name -> fall back rather than crash
            body = payload.decode("utf-8", "replace")
        return {
            "url": current,
            "status": status,
            "reason": reason,
            "headers": headers,
            "body": body,
            "chain": chain,
        }
    raise ReconError(f"more than {max_redirects} redirects")


def http_probe(url, timeout=5.0, allow_target=None):
    response = http_request(url, timeout=timeout, allow_target=allow_target)
    match = TITLE_RE.search(response["body"])
    response["title"] = unescape(re.sub(r"\s+", " ", match.group(1)).strip())[:200] if match else ""
    response["server"] = response["headers"].get("server", "")
    response["powered_by"] = response["headers"].get("x-powered-by", "")
    response["missing_headers"] = [h for h in SECURITY_HEADERS if h not in response["headers"]]
    response["present_headers"] = [h for h in SECURITY_HEADERS if h in response["headers"]]
    del response["body"]
    return response


def harvest(url, timeout=5.0, allow_target=None):
    response = http_request(url, timeout=timeout, allow_target=allow_target)
    body = response["body"]
    emails = sorted({e.lower() for e in EMAIL_RE.findall(body) if not e.lower().endswith(FILE_EXT_RE)})
    links = sorted({urljoin(response["url"], h) for h in re.findall(r"(?:href|src)=[\"']([^\"'#]+)", body, re.I)})
    return {"emails": emails, "links": links[:150], "link_count": len(links)}


# ---------------------------------------------------------------- active recon


def scan_ports(host, ports, timeout=1.0, threads=24):
    def probe(port):
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.settimeout(0.4)
                try:
                    banner = sock.recv(128).decode("latin-1", "replace").strip()
                except OSError:
                    banner = ""
        except OSError:
            return None
        return {"port": port, "service": SERVICE.get(port, "unknown"), "banner": banner[:120]}

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        return sorted((r for r in pool.map(probe, ports) if r), key=lambda r: r["port"])


def probe_paths(base, paths, timeout=5.0, threads=12, allow_target=None):
    """Fetch candidate paths. A catch-all 200 (same status as a random path) is ignored."""
    root = base.rstrip("/") + "/"
    try:
        baseline = http_request(urljoin(root, f"reconkit-{int(time.time())}-missing"), timeout=timeout,
                                max_bytes=0, allow_target=allow_target)["status"]
    except ReconError:
        baseline = None

    def check(relative):
        try:
            response = http_request(urljoin(root, relative), timeout=timeout, max_bytes=0,
                                    allow_target=allow_target)
        except ReconError:
            return None
        status = response["status"]
        if status not in EXISTING_STATUS:
            return None
        if status == baseline and status == 200:
            return None
        return {"path": "/" + relative.lstrip("/"), "status": status, "length": response["headers"].get("content-length", "")}

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        return sorted((r for r in pool.map(check, paths) if r), key=lambda r: r["path"])


def enumerate_subdomains(domain, words, timeout=2.0, threads=24):
    """Resolve word.domain for every word. Aborts if wildcard DNS would fake hits."""
    if not HAVE_DNSPYTHON:
        raise ReconError("subdomain enumeration needs dnspython: pip install -r requirements.txt")
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    try:
        resolver.resolve(f"reconkit-wildcard-{int(time.time())}.{domain}", "A")
        raise ReconError(f"{domain} has wildcard DNS - brute-force results would be noise")
    except dns.exception.DNSException:
        pass

    def lookup(word):
        name = f"{word}.{domain}"
        try:
            answers = resolver.resolve(name, "A", raise_on_no_answer=False)
        except dns.exception.DNSException:
            return None
        if answers.rrset is None:
            return None
        return {"host": name, "addresses": sorted(str(r) for r in answers)}

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        return sorted((r for r in pool.map(lookup, words) if r), key=lambda r: r["host"])


# ---------------------------------------------------------------- AI gateway


ROUTERPLUS_BASE_URL = "https://api.routerplus.com/v1"  # OpenAI-compatible surface
AI_MODEL = "gpt-4o-mini"  # any chat id from https://app.routerplus.com/api/models.json
AI_MAX_TOKENS = 1024
AI_DIGEST_CHARS = 12_000
BRIEF_PROMPT = (
    "You are a security analyst briefing an operator on an authorised recon engagement. "
    "Using only the reconkit results supplied, say what matters, the likely risk and the "
    "next check. Be concise and factual; never invent findings the results do not show."
)


def ai_client():
    """OpenAI-compatible client aimed at RouterPlus, or the SDK defaults without a key."""
    if not HAVE_OPENAI:
        raise ReconError("brief needs the openai package: pip install -r requirements.txt")
    key = os.environ.get("ROUTERPLUS_API_KEY", "").strip()
    try:
        if not key:  # no gateway key: stay on whatever provider the SDK already uses
            return openai.OpenAI()
        return openai.OpenAI(base_url=ROUTERPLUS_BASE_URL, api_key=key)
    except openai.OpenAIError as exc:
        raise ReconError(
            "brief needs a key: export ROUTERPLUS_API_KEY=... (or OPENAI_API_KEY for the SDK default)"
        ) from exc


def ai_brief(session, question, client=None):
    """Ask the model for a triage summary of the results collected so far."""
    if not session.results:
        raise ReconError("no results to brief yet - run a module first, e.g. dns <domain>")
    client = client or ai_client()
    messages = [
        {"role": "system", "content": BRIEF_PROMPT},
        {"role": "user", "content": f"{question}\n\n{render_markdown(session)[:AI_DIGEST_CHARS]}"},
    ]
    try:
        reply = client.chat.completions.create(
            model=os.environ.get("ROUTERPLUS_MODEL") or AI_MODEL,
            max_tokens=AI_MAX_TOKENS,
            messages=messages,
        )
    except openai.APIStatusError as exc:  # switch on error_type, never on message text
        headers = exc.response.headers
        kind = headers.get("x-tm-error-code") or f"http_{exc.status_code}"
        raise ReconError(
            f"model call failed ({kind}, request {headers.get('x-request-id', 'n/a')})"
        ) from exc
    except openai.APIError as exc:
        raise ReconError(f"model call failed: {exc}") from exc
    return (reply.choices[0].message.content or "").strip(), reply.usage


# ---------------------------------------------------------------- reporting


def render_markdown(session):
    scope = ", ".join(session.scope.entries) or "(none)"
    lines = [
        f"# Recon report: {scope}",
        "",
        f"- Generated: {now_iso()}",
        f"- Tool: reconkit {VERSION}",
        f"- Authorized scope: {scope}",
        f"- Authorized at: {session.scope.authorized_at or 'n/a'}",
        "",
    ]
    if not session.results:
        lines.append("_No results collected._")
    for result in session.results:
        lines += [f"## {result['kind']}: {result['target']}", "", _md_value(result["data"]), ""]
    return "\n".join(lines) + "\n"


def _md_value(value, indent=0):
    pad = "  " * indent
    if isinstance(value, dict):
        if not value:
            return f"{pad}- _(none)_"
        rows = []
        for key, item in value.items():
            if isinstance(item, (dict, list)) or (isinstance(item, str) and "\n" in item):
                rows += [f"{pad}- **{key}**:", _md_value(item, indent + 1)]
            else:
                rows.append(f"{pad}- **{key}**: {item}")
        return "\n".join(rows)
    if isinstance(value, list):
        if not value:
            return f"{pad}- _(none)_"
        if all(isinstance(item, dict) for item in value):
            keys = list(dict.fromkeys(k for item in value for k in item))
            rows = [f"{pad}| " + " | ".join(keys) + " |", f"{pad}|" + "|".join("---" for _ in keys) + "|"]
            for item in value:
                cells = [str(item.get(k, "")).replace("|", "\\|").replace("\n", " ") for k in keys]
                rows.append(f"{pad}| " + " | ".join(cells) + " |")
            return "\n".join(rows)
        return "\n".join(f"{pad}- {item}" for item in value)
    text = str(value)
    return f"{pad}```\n{text}\n{pad}```" if "\n" in text else f"{pad}{text}"


def write_report(session, path=None):
    label = re.sub(r"[^A-Za-z0-9._-]+", "_", session.scope.entries[0] if session.scope.entries else "session")
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = Path(path) if path else REPORT_DIR / f"{label}-{stamp}"
    base.parent.mkdir(parents=True, exist_ok=True)
    markdown_path = base.with_suffix(".md")
    json_path = base.with_suffix(".json")
    markdown_path.write_text(render_markdown(session), encoding="utf-8")
    json_path.write_text(json.dumps({
        "tool": f"reconkit {VERSION}",
        "generated": now_iso(),
        "scope": session.scope.entries,
        "authorized_at": session.scope.authorized_at,
        "results": session.results,
    }, indent=2), encoding="utf-8")
    return markdown_path, json_path


def load_wordlist(name):
    path = WORDLISTS / name
    if not path.exists():
        raise ReconError(f"wordlist missing: {path}")
    return [line.strip() for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")]


# ---------------------------------------------------------------- commands


def cmd_authorize(session, args):
    if not args:
        raise ReconError("usage: authorize <target[,target2]>")
    added = session.scope.authorize(" ".join(args))
    if not added:
        print(dim("  nothing new to authorize"))
        return
    print(good(f"  authorized: {', '.join(added)}"))
    print(dim("  only test systems you own or have written permission to assess."))


def cmd_status(session, args):
    print(title("\n  session"))
    print(f"  scope      {', '.join(session.scope.entries) or dim('(none - run authorize)')}")
    print(f"  authorized {session.scope.authorized_at or '-'}")
    print(f"  timeout    {session.timeout}s   threads {session.threads}")
    print(f"  results    {len(session.results)}")
    print(f"  dns        {'dnspython' if HAVE_DNSPYTHON else dim('stdlib fallback (A/AAAA only)')}")
    print(f"  llm        {'routerplus' if os.environ.get('ROUTERPLUS_API_KEY') else dim('no ROUTERPLUS_API_KEY - brief uses the OpenAI SDK defaults')}")


def cmd_dns(session, args):
    if not args:
        raise ReconError("usage: dns <domain>")
    target = normalize_host(args[0])
    gate(session, target)
    records = dns_records(target, session.timeout)
    if not records:
        raise ReconError(f"no DNS records for {target}")
    print(title(f"\n  dns  {target}"))
    for rtype, values in records.items():
        print(f"  {rtype:<6} {values[0]}")
        for extra in values[1:]:
            print(f"  {'':<6} {extra}")
    session.add("dns", target, records)


def cmd_whois(session, args):
    if not args:
        raise ReconError("usage: whois <domain>")
    target = normalize_host(args[0])
    gate(session, target)
    raw = whois_lookup(target, session.timeout + 3)
    summary = summarize_whois(raw)
    print(title(f"\n  whois  {target}"))
    if summary:
        for key, value in summary.items():
            print(f"  {key:<32} {value}")
    else:
        print(dim("  no recognisable fields; raw response follows"))
        print(raw.strip()[:2000])
    session.add("whois", target, summary or {"raw": raw[:4000]})


def cmd_tls(session, args):
    if not args:
        raise ReconError("usage: tls <host[:port]>")
    host, _, port = args[0].partition(":")
    if not port.isdigit():  # bare host, IPv6 literal or URL: no port given
        host, port = args[0], "443"
    target = normalize_host(host)
    gate(session, target)
    info = tls_info(target, int(port), session.timeout)
    print(title(f"\n  tls  {target}:{info['port']}"))
    print(f"  verified   {good('yes') if info['verified'] else bad('no - ' + info.get('error', ''))}")
    for key in ("tls_version", "cipher", "subject", "issuer", "not_before", "not_after", "expired"):
        if key in info:
            print(f"  {key:<10} {info[key]}")
    if info.get("sans"):
        print(f"  {'sans':<10} {', '.join(info['sans'])}")
    session.add("tls", target, info)


def cmd_http(session, args):
    if not args:
        raise ReconError("usage: http <url>")
    target = normalize_host(args[0])
    gate(session, target)
    info = http_probe(args[0], session.timeout, allow_target=session.scope.allows)
    print(title(f"\n  http  {info['url']}"))
    print(f"  status     {info['status']} {info['reason']}")
    if len(info["chain"]) > 1:
        print(f"  redirects  {' -> '.join(info['chain'])}")
    for key in ("title", "server", "powered_by"):
        if info.get(key):
            print(f"  {key:<10} {info[key]}")
    print(f"  headers    {dim('missing security headers:')} {', '.join(info['missing_headers']) or 'none'}")
    session.add("http", target, {
        "url": info["url"], "status": info["status"], "title": info["title"],
        "server": info["server"], "powered_by": info["powered_by"],
        "redirect_chain": info["chain"], "present_security_headers": info["present_headers"],
        "missing_security_headers": info["missing_headers"],
    })


def cmd_harvest(session, args):
    if not args:
        raise ReconError("usage: harvest <url>")
    target = normalize_host(args[0])
    gate(session, target)
    result = harvest(args[0], session.timeout, allow_target=session.scope.allows)
    print(title(f"\n  harvest  {result['link_count']} links, {len(result['emails'])} emails"))
    for email in result["emails"]:
        print(f"  email   {email}")
    for link in result["links"][:40]:
        print(f"  link    {link}")
    if result["link_count"] > 40:
        print(dim(f"  ... {result['link_count'] - 40} more links in the report"))
    session.add("harvest", target, result)


def cmd_ports(session, args):
    if not args:
        raise ReconError("usage: ports <host> [--all]")
    target = normalize_host(args[0])
    full = "--all" in args[1:]
    gate(session, target)
    ports = list(range(1, 1025)) if full else [port for port, _ in TOP_PORTS]
    print(dim(f"  scanning {len(ports)} TCP ports on {target} ..."))
    started = time.monotonic()
    found = scan_ports(target, ports, min(session.timeout, 2.0), session.threads)
    print(title(f"\n  ports  {target}  ({len(found)} open, {time.monotonic() - started:.1f}s)"))
    for entry in found:
        print(f"  {entry['port']:>5}/tcp  {entry['service']:<12} {dim(entry['banner'])}")
    if not found:
        print(dim("  no open ports in that range"))
    session.add("ports", target, found)


def cmd_paths(session, args):
    if not args:
        raise ReconError("usage: paths <url>")
    target = normalize_host(args[0])
    gate(session, target)
    paths = load_wordlist("paths.txt")
    print(dim(f"  probing {len(paths)} paths on {args[0]} ..."))
    found = probe_paths(args[0], paths, session.timeout, min(session.threads, 12),
                        allow_target=session.scope.allows)
    print(title(f"\n  paths  {args[0]}  ({len(found)} found)"))
    for entry in found:
        print(f"  {entry['status']}  {entry['path']:<32} {dim(entry['length'])}")
    session.add("paths", target, found)


def cmd_subs(session, args):
    if not args:
        raise ReconError("usage: subs <domain>")
    target = normalize_host(args[0])
    gate(session, target)
    words = load_wordlist("subdomains.txt")
    print(dim(f"  resolving {len(words)} candidate subdomains of {target} ..."))
    found = enumerate_subdomains(target, words, min(session.timeout, 3.0), session.threads)
    print(title(f"\n  subdomains  {target}  ({len(found)} live)"))
    for entry in found:
        print(f"  {entry['host']:<40} {', '.join(entry['addresses'])}")
    if not found:
        print(dim("  nothing resolved"))
    session.add("subdomains", target, found)


def cmd_report(session, args):
    markdown_path, json_path = write_report(session, args[0] if args else None)
    print(good(f"  wrote {markdown_path}"))
    print(good(f"  wrote {json_path}"))


def cmd_brief(session, args):
    question = " ".join(args) or "Summarise these results and say what to check next."
    answer, usage = ai_brief(session, question)
    print(title("\n  brief"))
    print(answer or dim("  (empty answer)"))
    if usage is not None:
        cost = getattr(usage, "cost", None)
        print(dim(
            f"  {usage.prompt_tokens} in / {usage.completion_tokens} out"
            + (f"  ${cost:.6f}" if isinstance(cost, (int, float)) else "")
        ))


def cmd_set(session, args):
    if len(args) != 2:
        raise ReconError("usage: set <timeout|threads> <value>")
    key, value = args[0].lower(), args[1]
    if key == "timeout":
        try:
            session.timeout = max(0.5, min(60.0, float(value)))
        except ValueError as exc:
            raise ReconError("timeout must be a number") from exc
    elif key == "threads":
        try:
            session.threads = max(1, min(128, int(value)))
        except ValueError as exc:
            raise ReconError("threads must be an integer") from exc
    else:
        raise ReconError(f"unknown setting: {key}")
    print(dim(f"  {key} = {getattr(session, key)}"))


COMMANDS = {
    "authorize": (cmd_authorize, "authorize <target[,target]>", "declare the scope you are permitted to test"),
    "status": (cmd_status, "status", "show scope, settings and result count"),
    "dns": (cmd_dns, "dns <domain>", "A, AAAA, MX, NS, TXT, CNAME, SOA, CAA records"),
    "whois": (cmd_whois, "whois <domain>", "registration data via WHOIS"),
    "tls": (cmd_tls, "tls <host[:port]>", "verified certificate, protocol and cipher"),
    "http": (cmd_http, "http <url>", "status, redirects, title and security headers"),
    "harvest": (cmd_harvest, "harvest <url>", "emails and links from a page"),
    "ports": (cmd_ports, "ports <host> [--all]", "TCP connect scan (top 63 ports, or 1-1024)"),
    "paths": (cmd_paths, "paths <url>", "probe common paths from wordlists/paths.txt"),
    "subs": (cmd_subs, "subs <domain>", "brute-force subdomains from wordlists/subdomains.txt"),
    "report": (cmd_report, "report [path]", "write Markdown + JSON report"),
    "brief": (cmd_brief, "brief [question]", "AI triage summary of the results (RouterPlus)"),
    "set": (cmd_set, "set <timeout|threads> <value>", "tune the scanner"),
}
ALIASES = {"?": "help", "exit": "quit", "q": "quit", "cls": "clear"}


def cmd_help(session=None, args=None):
    print(title("\n  commands"))
    for name, (_, usage, description) in COMMANDS.items():
        print(f"  {usage:<32} {description}")
    print(f"  {'help':<32} this list")
    print(f"  {'clear':<32} clear results, keep scope")
    print(f"  {'quit':<32} leave the shell")
    print(dim("\n  active modules (ports, paths, subs, http, harvest) require an authorized scope."))


def cmd_clear(session, args):
    session.results.clear()
    print(dim("  results cleared"))


def dispatch(session, line):
    """Run one command line. Returns False when the shell should exit."""
    try:
        parts = shlex.split(line)
    except ValueError as exc:
        session.errors += 1
        print(bad(f"  parse error: {exc}"))
        return True
    if not parts:  # blank line, e.g. -c ""
        return True
    name, args = parts[0], parts[1:]
    name = ALIASES.get(name.lower(), name.lower())
    if name in ("quit", "help", "clear"):
        if name == "quit":
            return False
        (cmd_help if name == "help" else cmd_clear)(session, args)
        return True
    if name not in COMMANDS:
        session.errors += 1
        print(bad(f"  unknown command: {name}") + dim("  (try: help)"))
        return True
    try:
        COMMANDS[name][0](session, args)
    except ScopeError as exc:
        session.errors += 1
        print(bad(f"  refused: {exc}"))
    except (ReconError, OSError) as exc:
        session.errors += 1
        print(bad(f"  error: {exc}"))
    except KeyboardInterrupt:
        print(warn("\n  interrupted"))
    return True


def prompt_for(session):
    scope = session.scope.entries[0] if session.scope.entries else "no scope"
    return f"reconkit[{scope}]> "


def repl(session):
    try:
        import readline  # noqa: F401  line editing + history when available
        history = Path.home() / ".reconkit_history"
        try:
            readline.read_history_file(history)
        except OSError:
            pass
        readline.set_history_length(1000)
    except ImportError:
        readline, history = None, None

    print(title(f"\n  reconkit {VERSION}") + dim("  -  interactive recon shell"))
    print(dim("  type 'help' for commands, 'authorize <target>' before scanning"))
    print(dim("  only test systems you own or have written permission to assess\n"))
    while True:
        try:
            line = input(prompt_for(session)).strip()
        except EOFError:
            print()
            break
        except KeyboardInterrupt:
            print()
            continue
        if not line:
            continue
        if not dispatch(session, line):
            break
    if readline is not None:
        try:
            readline.write_history_file(history)
        except OSError:
            pass
    if session.results:
        print(dim("  results kept in memory - run 'report' next time to save them."))
    print(dim("  bye"))


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="reconkit",
        description="Interactive, scope-guarded reconnaissance and scanning toolkit.",
        epilog="Only scan systems you own or have written permission to test.",
    )
    parser.add_argument("-c", "--command", action="append", metavar="CMD",
                        help="run a command non-interactively (repeatable), then exit")
    parser.add_argument("-a", "--authorize", metavar="TARGET",
                        help="pre-authorize a target or comma-separated targets")
    parser.add_argument("--timeout", type=float, default=5.0, help="network timeout in seconds (default 5)")
    parser.add_argument("--threads", type=int, default=24, help="concurrent workers (default 24)")
    parser.add_argument("--version", action="version", version=f"reconkit {VERSION}")
    options = parser.parse_args(argv)

    session = Session(timeout=options.timeout, threads=options.threads)
    if options.authorize:
        session.scope.authorize(options.authorize)
    if options.command:
        for command in options.command:
            if not dispatch(session, command):
                break
        return 1 if session.errors else 0
    repl(session)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
