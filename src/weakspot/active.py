"""Checks that send test input. Run only after permission.check_permission() says yes.

Rules every probe here keeps to:
- it proves a weakness with a harmless marker, and never reads, changes or deletes data for real;
- SQL probes only ever narrow a query (AND), never widen it (OR), stack statements or delay the database;
- evidence never contains secret values that the site leaked.
"""

from __future__ import annotations

import html
import re
import secrets
from urllib.parse import quote_plus, urlsplit

from .client import Client, Response
from .crawl import InputPoint, SiteMap, parse
from .findings import Finding

SQL_ERROR = re.compile(
    r"SQL syntax.{0,40}MySQL|sqlite3\.\w*Error|unrecognized token: |near \"[^\"]*\": syntax error|"
    r"ORA-\d{5}|PG::SyntaxError|unterminated quoted string at or near|Unclosed quotation mark after|"
    r"SQLSTATE\[(42|HY)", re.I)
REDIRECT_HOST = "weakspot-check.invalid"  # .invalid can never be a real site
REDIRECT_NAME = re.compile(r"next|url|redirect|return|goto|dest|continue|target|back", re.I)
FILE_NAME = re.compile(r"file|path|doc|page|template|download|folder|include|name", re.I)
PASSWD = re.compile(r"(?:^|>)root:[^:\n]*:0:0:", re.M)

EXPOSED = [
    ("/.env", re.compile(r"^[A-Z][A-Z0-9_]*\s*=", re.M)),
    ("/.git/HEAD", re.compile(r"\A(ref: refs/|[0-9a-f]{40}\s*\Z)")),
    ("/.git/config", re.compile(r"^\[core\]", re.M)),
    ("/backup.sql", re.compile(r"CREATE TABLE|INSERT INTO", re.I)),
    ("/dump.sql", re.compile(r"CREATE TABLE|INSERT INTO", re.I)),
    ("/wp-config.php.bak", re.compile(r"DB_PASSWORD")),
    ("/phpinfo.php", re.compile(r"<title>.*phpinfo\(\)", re.I)),
    ("/server-status", re.compile(r"Apache Server Status", re.I)),
]


def _send(client: Client, point: InputPoint, name: str, value: str, why: str) -> Response:
    fields = {**point.fields, name: value}
    if point.method == "GET":
        return client.get(point.url, params=fields, why=why)
    return client.request("POST", point.url, data=fields, why=why)


def _finding(kind: str, point: InputPoint, name: str, value: str, evidence: str, **kw) -> Finding:
    return Finding(kind, point.path, evidence, param=name, method=point.method, sent=value, **kw)


def _as_if(body: str, sent: str, value: str) -> str:
    """The page as it would look had it echoed `value` where it echoed what we sent."""
    for write in (str, html.escape, lambda t: html.escape(t).replace("&#x27;", "&#39;"),
                  lambda t: html.escape(t).replace("&#x27;", "&#039;"),
                  lambda t: html.escape(t, quote=False), quote_plus):
        body = body.replace(write(sent), write(value))
    return body


def check_xss(client: Client, point: InputPoint, name: str) -> Finding | None:
    mark = "ws" + secrets.token_hex(4)
    probes = [f"</script></textarea></title><{mark}>", f'" {mark}="1', f"' {mark}='1"]
    base = point.fields[name]
    for probe in probes:
        r = _send(client, point, name, base + probe, "Cross-site scripting")
        if not r.is_html or mark not in r.body:
            return None  # not echoed at all, so the other forms will not be either
        page = parse(r.url, r.body)
        if mark in page.tags or mark in page.attrs:
            what = "element" if mark in page.tags else "attribute"
            return _finding("xss", point, name, base + probe,
                            f"The page contained our harmless <{mark}> marker as a real HTML {what}, not as text")
    return None


def check_sql(client: Client, point: InputPoint, name: str) -> Finding | None:
    value = point.fields[name]
    before = _send(client, point, name, value, "SQL injection: normal value")
    if SQL_ERROR.search(before.body):
        return None  # already broken, so an error proves nothing
    quoted = _send(client, point, name, value + "'", "SQL injection: one quote")
    if hit := SQL_ERROR.search(quoted.body):
        doubled = _send(client, point, name, value + "''", "SQL injection: balanced quotes")
        if not SQL_ERROR.search(doubled.body):
            return _finding("sql-injection", point, name, value + "'",
                            f"One quote caused a database error ({hit.group(0)[:80]}), two quotes did not")
    pairs = [(f"{value}' AND '1'='1", f"{value}' AND '1'='2"),
             (f"{value}%' AND '1%'='1", f"{value}%' AND '1%'='2")]
    if value.isdigit():
        pairs.insert(0, (f"{value} AND 1=1", f"{value} AND 1=2"))
    normal = before.body
    for yes, no in pairs:
        same = _send(client, point, name, yes, "SQL injection: true condition")
        if (same.status, _as_if(same.body, yes, value)) != (before.status, normal):
            continue
        other = _send(client, point, name, no, "SQL injection: false condition")
        if (other.status, _as_if(other.body, no, value)) == (before.status, normal):
            continue
        # Ask again, so a page that changes by itself is not mistaken for a hole.
        again_yes = _send(client, point, name, yes, "SQL injection: confirm true")
        again_no = _send(client, point, name, no, "SQL injection: confirm false")
        if _as_if(again_yes.body, yes, value) == normal and again_no.status == other.status \
                and _as_if(again_no.body, no, value) == _as_if(other.body, no, value):
            return _finding("sql-injection", point, name, no,
                            "Adding a true condition kept the page the same and a false one changed it, twice")
    return None


def check_template(client: Client, point: InputPoint, name: str) -> Finding | None:
    a, b = secrets.randbelow(9000) + 1000, secrets.randbelow(9000) + 1000
    for probe in (f"{{{{{a}*{b}}}}}", f"${{{a}*{b}}}", f"<%= {a}*{b} %>"):
        r = _send(client, point, name, probe, "Template injection")
        if str(a * b) in r.body:
            return _finding("template-injection", point, name, probe,
                            f"The server did the sum and answered {a * b}")
    return None


def check_traversal(client: Client, point: InputPoint, name: str) -> Finding | None:
    if not (FILE_NAME.search(name) or re.search(r"\.\w{2,4}$", point.fields[name])):
        return None
    for probe in ("../" * 8 + "etc/passwd", "/etc/passwd", "....//" * 8 + "etc/passwd"):
        r = _send(client, point, name, probe, "File access")
        if PASSWD.search(r.body):
            return _finding("path-traversal", point, name, probe,
                            "The answer had the layout of the system's user list (contents not stored)")
    return None


def check_redirect(client: Client, point: InputPoint, name: str) -> Finding | None:
    if not (REDIRECT_NAME.search(name) or re.match(r"https?://|/", point.fields[name])):
        return None
    for probe in (f"https://{REDIRECT_HOST}/", f"//{REDIRECT_HOST}/"):
        r = _send(client, point, name, probe, "Open redirect")
        try:
            host = urlsplit(r.location).hostname
        except ValueError:
            continue
        if host == REDIRECT_HOST:
            return _finding("open-redirect", point, name, probe, f"Answered {r.status} with Location: {r.location}")
    return None


def check_command(client: Client, point: InputPoint, name: str) -> Finding | None:
    base = point.fields[name]
    mark = "ws" + secrets.token_hex(4)
    # Only a shell turns $(echo mark) or `echo mark` into the bare marker. Plain echoing of the
    # input keeps the literal $(...) text, so marker-present-and-payload-absent means execution.
    for raw in (f"$(echo {mark})", f"`echo {mark}`"):
        r = _send(client, point, name, base + raw, "Command injection")
        if mark in r.body and raw not in r.body and f"echo {mark}" not in r.body:
            return _finding("command-injection", point, name, base + raw,
                            f"The server ran a harmless echo and returned our marker {mark} on its own")
    return None


def check_crlf(client: Client, point: InputPoint, name: str) -> Finding | None:
    mark = "ws" + secrets.token_hex(4)
    probe = point.fields[name] + f"\r\nWeakSpot-Probe: {mark}"
    r = _send(client, point, name, probe, "Header injection")
    if any(v == mark for k, v in r.headers if k.lower() == "weakspot-probe"):
        return _finding("crlf-injection", point, name, probe,
                        f"Our newline-split value became a real response header (WeakSpot-Probe: {mark})")
    return None


INPUT_CHECKS = [check_sql, check_command, check_xss, check_template, check_traversal,
                check_crlf, check_redirect]


def check_site(client: Client, site: SiteMap) -> list[Finding]:
    """Checks that are about the server rather than one input."""
    out: list[Finding] = []
    root = str(client.origin)
    for path, looks_right in EXPOSED:
        r = client.get(root + path, why="Private file")
        if r.status == 200 and looks_right.search(r.body) and not (r.is_html and path[1] == "."):
            shown = f"{path} answered 200 with {len(r.body)} characters"
            if path == "/.env":
                names = re.findall(r"^([A-Z][A-Z0-9_]*)\s*=", r.body, re.M)[:6]
                shown += f". Names found: {', '.join(names)} (values not stored)"
            out.append(Finding("exposed-file", path, shown,
                               severity="medium" if path in ("/phpinfo.php", "/server-status") else ""))
    forged = f"weakspot-check.invalid"
    for path in dict.fromkeys(urlsplit(page.url).path or "/" for page, _ in site.pages if page.status == 200):
        r = client.get(root + path, headers={"Host": forged}, why="Host header injection")
        if forged in r.location or (r.is_html and f"//{forged}" in r.body):
            out.append(Finding("host-header-injection", path, f"A forged Host '{forged}' came back in the page's links or redirect",
                               sent=f"Host: {forged}"))
            break
    for path in ("/graphql", "/api/graphql", "/graphql/console"):
        r = client.get(root + path, params={"query": "{__schema{queryType{name}}}"}, why="GraphQL introspection")
        if r.status == 200 and '"__schema"' in r.body.replace(" ", "") and '"queryType"' in r.body.replace(" ", ""):
            out.append(Finding("graphql-introspection", path, "The endpoint answered a schema-introspection query"))
            break
    r = client.get(root + "/.well-known/security.txt", why="security.txt")
    if r.status != 200 or "contact" not in r.body.lower():
        out.append(Finding("no-security-txt", "/.well-known/security.txt", f"Answered {r.status or 'no response'}"))
    r = client.request("TRACE", root + "/", headers={"X-WeakSpot": "echo-check"}, why="TRACE method")
    if r.status == 200 and "echo-check" in r.body:
        out.append(Finding("trace-enabled", "/", "The request header was echoed back", method="TRACE"))
    for path in dict.fromkeys(urlsplit(page.url).path or "/" for page, _ in site.pages if page.status == 200):
        origin = f"https://{REDIRECT_HOST}"
        r = client.get(root + path, headers={"Origin": origin}, why="Cross-site reading (CORS)")
        if r.header("access-control-allow-origin") == origin and \
                r.header("access-control-allow-credentials").lower() == "true":
            out.append(Finding("cors-credentials", path, f"Allowed the made-up site {origin}, with cookies",
                               sent=f"Origin: {origin}"))
    return out


def run(client: Client, site: SiteMap, include_post: bool, add) -> None:
    for item in check_site(client, site):
        add(item)
    for point in site.points:
        if point.method not in ("GET", "POST") or (point.method == "POST" and not include_post):
            continue
        for name in point.testable():
            for check in INPUT_CHECKS:
                found = check(client, point, name)
                if found:
                    add(found)
