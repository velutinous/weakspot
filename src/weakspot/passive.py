"""Checks that only read what a normal visit returns."""

from __future__ import annotations

import re
import time
from urllib.parse import urlsplit

from .client import Client, Response
from .crawl import TOKENISH, PageParser, SiteMap
from . import knowledge
from .findings import Finding

ERROR_TEXT = re.compile(
    r"Traceback \(most recent call last\)|SQL syntax.{0,40}MySQL|sqlite3\.\w*Error|"
    r"unrecognized token: |near \"[^\"]*\": syntax error|ORA-\d{5}|PG::\w+Error|"
    r"unterminated quoted string at or near|Unclosed quotation mark after|SQLSTATE\[|"
    r"Fatal error: .{0,120} on line \d+|at [\w.$]+\([\w]+\.java:\d+\)", re.I)
LISTING = re.compile(r"<title>\s*(Index of /|Directory listing for )", re.I)
SESSION_NAME = re.compile(r"sess|sid|auth|token|login|jwt", re.I)


def path_of(url: str) -> str:
    return urlsplit(url).path or "/"


def script_policy(csp: str) -> str | None:
    rules = {}
    for part in csp.lower().split(";"):
        words = part.split()
        if words:
            rules.setdefault(words[0], " ".join(words[1:]))
    return rules.get("script-src", rules.get("default-src"))


def _headers(r: Response, https: bool) -> list[Finding]:
    path, out = path_of(r.url), []
    csp = r.header("content-security-policy")
    policy = script_policy(csp)
    if not csp:
        out.append(Finding("no-csp", path, "Content-Security-Policy header: not sent"))
    elif policy is None:
        out.append(Finding("no-csp", path, f"No script rule in: {csp[:200]}"))
    elif "'unsafe-inline'" in policy and not re.search(r"'nonce-|'sha\d|'strict-dynamic'", policy):
        out.append(Finding("no-csp", path, f"Allows inline scripts: {policy[:200]}"))
    if "frame-ancestors" not in csp.lower() and not r.header("x-frame-options"):
        out.append(Finding("clickjacking", path, "Neither X-Frame-Options nor frame-ancestors is sent"))
    if r.header("x-content-type-options").lower() != "nosniff":
        out.append(Finding("no-nosniff", path, "X-Content-Type-Options header: not sent"))
    if not r.header("referrer-policy"):
        out.append(Finding("no-referrer-policy", path, "Referrer-Policy header: not sent"))
    if https and not r.header("strict-transport-security"):
        out.append(Finding("no-hsts", path, "Strict-Transport-Security header: not sent"))
    return out


def _cache(r: Response) -> list[Finding]:
    sets_session = any(SESSION_NAME.search(c.split("=")[0]) and not re.search(r"csrf|xsrf", c, re.I)
                       for c in r.header_list("set-cookie"))
    cache = r.header("cache-control").lower()
    if sets_session and "no-store" not in cache and "private" not in cache:
        return [Finding("cache-sensitive", path_of(r.url), f"Sets a session cookie but Cache-Control is '{cache or 'not sent'}'")]
    return []


def _cookies(r: Response, https: bool) -> list[Finding]:
    out = []
    for item in r.header_list("set-cookie"):
        name = item.split("=")[0].strip()
        flags = {p.split("=")[0].strip().lower() for p in item.split(";")[1:]}
        session = bool(SESSION_NAME.search(name)) and not re.search(r"csrf|xsrf", name, re.I)
        missing = [label for label, needed in (
            ("HttpOnly", session), ("Secure", https), ("SameSite", session))
            if needed and label.lower() not in flags]
        if missing:
            out.append(Finding("cookie-flags", path_of(r.url), f"Cookie '{name}' has no {', '.join(missing)}",
                               param=name, severity="medium" if session else "low"))
    return out


def _page(r: Response, page: PageParser, client: Client) -> list[Finding]:
    path, out = path_of(r.url), []
    https = client.origin.scheme == "https"
    for tag, url, attrs in page.resources:
        if tag in ("script", "link"):
            hit = knowledge.identify(url)
            if hit:
                lib, version, _, severity, note = hit
                out.append(Finding("vulnerable-library", path, f"{lib} {version}: {note}",
                                   param=f"{lib}@{version}", severity=severity))
        if https and url.startswith("http://") and tag in ("script", "iframe", "link"):
            out.append(Finding("mixed-content", path, f"<{tag}> loads {url[:200]}"))
        if tag == "script" and url.startswith(("http://", "https://")) and not client.origin.contains(url) \
                and not attrs.get("integrity"):
            out.append(Finding("no-sri", path, f"<script src=\"{url[:200]}\"> has no integrity attribute"))
    for form in page.forms:
        if form.method == "POST" and not any(TOKENISH.search(n) for n in form.fields):
            out.append(Finding("csrf", path_of(form.action), f"Form on {path} sends: {', '.join(form.fields) or 'no fields'}",
                               method="POST", confidence="likely"))
    return out


def run(client: Client, site: SiteMap) -> list[Finding]:
    https = client.origin.scheme == "https"
    out: list[Finding] = []
    if not https and not client.is_loopback:
        out.append(Finding("no-https", "/", f"The scanned address is {client.origin}"))
    if client.tls_expires:
        days = int((client.tls_expires - time.time()) / 86400)
        if days < 14:
            out.append(Finding("tls-expiring", "/", f"Expires in {days} days"))
    for r, page in site.pages:
        out += _cookies(r, https)
        out += _cache(r)
        for name in ("server", "x-powered-by"):
            if re.search(r"\d+\.\d+", r.header(name)):
                out.append(Finding("version-disclosure", path_of(r.url), f"{name.title()}: {r.header(name)[:120]}"))
        if hit := ERROR_TEXT.search(r.body):
            out.append(Finding("error-details", path_of(r.url), f"Page contains: {hit.group(0)[:120]}"))
        if page is None:
            continue
        if 200 <= r.status < 300:
            out += _headers(r, https)
            out += _page(r, page, client)
        if LISTING.search(r.body):
            out.append(Finding("directory-listing", path_of(r.url), "Page title is a folder listing"))
    return out
