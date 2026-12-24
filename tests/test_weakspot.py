import json
import re
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from weakspot import cli, report
from weakspot.client import Client, Origin, ScanStopped, TargetError
from weakspot.demo_shop import FAKE_ENV, Shop
from weakspot.permission import VERIFY_PATH, token_for
from weakspot.scanner import PermissionRefused, scan


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("WEAKSPOT_HOME", str(tmp_path / "home"))


@contextmanager
def site(answer):
    """A local site. answer(method, path, args, headers) -> (status, headers, body)"""
    seen = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def go(self):
            parts = urlsplit(self.path)
            seen.append((self.command, self.path))
            args = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
            status, headers, body = answer(self.command, parts.path, args, self.headers)
            self.send_response(status)
            for k, v in {"Content-Type": "text/html", **headers}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body.encode())

        do_GET = do_POST = do_TRACE = go

    server = ThreadingHTTPServer(("127.0.0.1", 0), H)
    server.seen = seen
    server.url = f"http://127.0.0.1:{server.server_address[1]}/"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def active(url, **kw):
    return scan(url, run_active=True, rate=1000, **kw)


def found(result):
    return {(f.kind, f.path, f.param) for f in result.findings}


# -- what it finds -------------------------------------------------------------

PLANTED = {
    ("sql-injection", "/search", "q"), ("sql-injection", "/product", "id"),
    ("sql-injection", "/login", "user"), ("sql-injection", "/login", "pass"),
    ("xss", "/search", "q"), ("template-injection", "/card", "message"),
    ("path-traversal", "/recipe", "file"), ("open-redirect", "/go", "next"),
    ("exposed-file", "/.env", ""), ("cors-credentials", "/api/basket", ""),
    ("directory-listing", "/uploads/", ""), ("csrf", "/login", ""), ("cookie-flags", "/", "session"),
    ("no-csp", "/", ""), ("clickjacking", "/", ""), ("no-nosniff", "/", ""),
    ("no-referrer-policy", "/", ""), ("version-disclosure", "/", ""),
    ("command-injection", "/ping", "host"), ("crlf-injection", "/track", "ref"),
    ("host-header-injection", "/", ""), ("graphql-introspection", "/graphql", ""),
    ("vulnerable-library", "/", "jquery@3.4.1"), ("no-security-txt", "/.well-known/security.txt", ""),
    ("cache-sensitive", "/", ""),
}


def test_finds_every_planted_hole_and_nothing_else():
    with Shop() as shop:
        assert found(active(shop.url, include_post=True)) == PLANTED


def test_repaired_shop_is_clean():
    with Shop(repaired=True) as shop:
        result = active(shop.url, include_post=True)
    assert found(result) == set()
    assert result.complete and len(result.requests) > 50


def test_passive_scan_sends_no_test_input():
    with Shop() as shop:
        result = scan(shop.url, rate=1000)
    assert {r["why"] for r in result.requests} == {"Read page"}
    assert "sql-injection" not in {f.kind for f in result.findings}
    assert "no-csp" in {f.kind for f in result.findings}


def test_leaked_values_are_not_stored():
    with Shop() as shop:
        text = json.dumps(active(shop.url).to_dict())
    assert "DB_PASSWORD" in text
    for line in FAKE_ENV.splitlines():
        assert line.split("=")[1] not in text
    assert "made-up demo data" not in text


# -- false alarms --------------------------------------------------------------

def test_page_that_changes_every_time_is_not_sql_injection():
    count = iter(range(10_000))
    with site(lambda m, p, a, h: (200, {}, f'<a href="/p?id=1">x</a> visit {next(count)}')) as s:
        assert "sql-injection" not in {f.kind for f in active(s.url).findings}


def test_safely_escaped_echo_is_not_a_finding():
    import html
    page = lambda m, p, a, h: (200, {}, f'<a href="/s?q=tea">x</a><p>{html.escape(a.get("q", ""))}</p>')
    with site(page) as s:
        assert not {f.kind for f in active(s.url).findings} & {"xss", "sql-injection", "template-injection"}


def test_site_that_answers_200_to_everything_has_no_exposed_files():
    with site(lambda m, p, a, h: (200, {}, "<h1>Welcome</h1>")) as s:
        assert "exposed-file" not in {f.kind for f in active(s.url).findings}


def test_attribute_breakout_is_xss():
    page = lambda m, p, a, h: (200, {}, '<a href="/s?q=tea">x</a><input value="%s">'
                               % a.get("q", "").replace("<", "&lt;").replace(">", "&gt;"))
    with site(page) as s:
        assert ("xss", "/s", "q") in found(active(s.url))


# -- limits --------------------------------------------------------------------

@pytest.fixture
def remote(monkeypatch):
    """Pretend the test site is on another machine."""
    monkeypatch.setattr(Client, "is_loopback", property(lambda self: False))


def test_active_scan_of_another_machine_is_refused_before_any_test(remote):
    with site(lambda m, p, a, h: (404, {}, "no")) as s:
        with pytest.raises(PermissionRefused):
            active(s.url)
        assert s.seen == [("GET", VERIFY_PATH)]


@pytest.mark.parametrize("change", [
    lambda t: "weakspot-verify=wrong", lambda t: f"<p>{t}</p>", lambda t: ""])
def test_wrong_permission_file_is_refused(remote, change):
    with site(lambda m, p, a, h: (200, {}, change(token_for(Origin.parse(s.url))))) as s:
        with pytest.raises(PermissionRefused):
            active(s.url)


def test_permission_file_behind_a_redirect_is_refused(remote):
    with site(lambda m, p, a, h: (302, {"Location": "/token"}, token_for(Origin.parse(s.url)))) as s:
        with pytest.raises(PermissionRefused):
            active(s.url)


def test_right_permission_file_allows_the_scan(remote):
    def answer(m, p, a, h):
        return (200, {}, token_for(Origin.parse(s.url)) + "\n") if p == VERIFY_PATH else (200, {}, "hi")
    with site(answer) as s:
        result = active(s.url)
    assert result.complete and "Permission file found" in result.permission


def test_token_belongs_to_one_address():
    tokens = {token_for(Origin.parse(u)) for u in
              ("https://a.example", "https://b.example", "http://a.example", "https://a.example:8443")}
    assert len(tokens) == 4


def test_never_leaves_the_site_or_touches_risky_links():
    page = ('<a href="/ok">1</a><a href="/account/delete?id=1">2</a><a href="/logout">3</a>'
            '<form method="post" action="/checkout"><input name="card"></form>')
    with site(lambda m, p, a, h: (200, {}, "elsewhere")) as other:
        links = f'<a href="{other.url}">4</a><form action="{other.url}s"><input name="q"></form>'
        with site(lambda m, p, a, h: (302, {"Location": other.url}, "") if p == "/ok" else (200, {}, page + links)) as s:
            result = active(s.url, include_post=True)
            assert not [x for x in s.seen if re.search("delete|logout|checkout", x[1])]
        assert other.seen == []
    assert len(result.not_tested) == 3


def test_forms_that_post_are_left_alone_by_default():
    with Shop() as shop:
        result = active(shop.url)
    assert "POST" not in {r["method"] for r in result.requests}
    assert any("--include-post-forms" in line for line in result.not_tested)


def test_stops_when_the_site_is_too_busy_and_keeps_partial_results():
    calls = iter(range(1000))
    with site(lambda m, p, a, h: (200 if next(calls) < 2 else 503, {}, '<a href="/a">a</a><a href="/b">b</a>')) as s:
        result = active(s.url)
    assert not result.complete and len(result.requests) == 3 and len(result.pages) == 2
    assert "too busy" in result.notes[0]


def test_request_limit_and_rate():
    import time
    with site(lambda m, p, a, h: (200, {}, "x")) as s:
        client = Client(Origin.parse(s.url), rate=20, max_requests=5)
        start = time.monotonic()
        for _ in range(5):
            client.get(s.url)
        assert time.monotonic() - start >= 0.19
        with pytest.raises(ScanStopped):
            client.get(s.url)
        with pytest.raises(ValueError):
            client.get("http://127.0.0.1:1/")


# -- report and command line -----------------------------------------------------

def test_report_cannot_be_broken_by_a_hostile_page(tmp_path):
    evil = "</script><img src=x onerror=alert(1)>"
    with site(lambda m, p, a, h: (200, {"X-Powered-By": f"9.9 {evil}"}, "x")) as s:
        result = scan(s.url, rate=1000)
    assert evil in json.dumps(result.to_dict())
    page = report.render([("Evil", result)])
    assert "onerror=alert(1)>" not in page and page.count("</script>") == 1


def test_command_line(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with Shop() as shop:
        assert cli.main(["scan", shop.url, "--rate", "20", "--fail-on", "high"]) == 0  # nothing high without --active
        assert cli.main(["scan", shop.url, "--rate", "20", "--fail-on", "medium"]) == 1
    assert (tmp_path / "weakspot-report" / "report.html").exists()
    assert cli.main(["authorize", "https://shop.example"]) == 0
    assert VERIFY_PATH in capsys.readouterr().out
    assert cli.main(["scan", "ftp://x"]) == 2
    with pytest.raises(SystemExit):
        cli.main(["scan", "http://127.0.0.1", "--rate", "500"])


def test_unreachable_site_is_an_error_not_a_clean_result():
    with pytest.raises(TargetError):
        scan("http://127.0.0.1:1/", rate=1000)


# -- HTTPS ---------------------------------------------------------------------

@pytest.fixture
def https_site(tmp_path):
    import shutil
    import ssl
    import subprocess
    if not shutil.which("openssl"):
        pytest.skip("openssl is not installed")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "5", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True)
    headers = {"Set-Cookie": "session=1; HttpOnly; SameSite=Lax"}
    with site(lambda m, p, a, h: (200, headers, '<script src="http://cdn.example/x.js"></script>')) as s:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        s.socket = context.wrap_socket(s.socket, server_side=True)
        yield s.url.replace("http:", "https:"), cert


def test_https_checks(https_site, monkeypatch):
    url, cert = https_site
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    kinds = {f.kind for f in active(url).findings}
    assert {"tls-expiring", "no-hsts", "mixed-content", "cookie-flags", "no-sri"} <= kinds
    assert "tls-invalid" not in kinds


def test_untrusted_certificate_is_reported_and_stops_the_scan(https_site):
    result = scan(https_site[0], rate=1000)
    assert [f.kind for f in result.findings] == ["tls-invalid"] and not result.complete


# -- advanced checks -----------------------------------------------------------

def test_command_injection_needs_real_execution_not_an_echo():
    import html
    # Reflects the input verbatim; the literal $(echo ...) stays, so it must NOT be flagged.
    page = lambda m, p, a, h: (200, {}, f'<a href="/x?c=1">x</a><p>{html.escape(a.get("c", ""))}</p>')
    with site(page) as s:
        assert "command-injection" not in {f.kind for f in active(s.url).findings}

    # Actually runs the echo, so the marker appears alone: this must be flagged.
    import re as _re
    def run(m, p, a, h):
        c = a.get("c", "")
        out = _re.sub(r"\$\(echo (\w+)\)|`echo (\w+)`", lambda x: x[1] or x[2], c)
        return (200, {}, f'<a href="/x?c=1">x</a><pre>{out}</pre>')
    with site(run) as s:
        assert ("command-injection", "/x", "c") in found(active(s.url))


def test_crlf_header_injection():
    def answer(m, p, a, h):
        return (200, {"X-Echo": a.get("ref", "")}, '<a href="/t?ref=home">x</a>')
    with site(answer) as s:
        assert ("crlf-injection", "/t", "ref") in found(active(s.url))


def test_vulnerable_library_detected_by_version():
    old = '<a href="/a">x</a><script src="/js/jquery-3.4.1.min.js"></script>'
    new = '<a href="/a">x</a><script src="/js/jquery-3.7.1.min.js"></script>'
    with site(lambda m, p, a, h: (200, {}, old)) as s:
        assert "vulnerable-library" in {f.kind for f in active(s.url).findings}
    with site(lambda m, p, a, h: (200, {}, new)) as s:
        assert "vulnerable-library" not in {f.kind for f in active(s.url).findings}


def test_graphql_introspection():
    def answer(m, p, a, h):
        if p == "/graphql" and "__schema" in a.get("query", ""):
            return (200, {"Content-Type": "application/json"}, '{"data":{"__schema":{"queryType":{"name":"Query"}}}}')
        return (200, {}, '<a href="/">home</a>')
    with site(answer) as s:
        assert "graphql-introspection" in {f.kind for f in active(s.url).findings}


def test_grade_and_headline():
    with Shop() as shop:
        bad = active(shop.url, include_post=True)
    with Shop(repaired=True) as shop:
        good = active(shop.url, include_post=True)
    assert bad.grade == "F" and bad.score == 0 and "command" in bad.headline.lower()
    assert good.grade == "A" and good.score == 100 and not good.findings


def test_sarif_is_valid_shape():
    from weakspot import sarif
    with Shop() as shop:
        result = active(shop.url, include_post=True)
    doc = sarif.build([("demo", result)])
    assert doc["version"] == "2.1.0" and doc["runs"][0]["tool"]["driver"]["name"] == "WeakSpot"
    assert len(doc["runs"][0]["results"]) == len(result.findings)
    levels = {r["level"] for r in doc["runs"][0]["results"]}
    assert levels <= {"error", "warning", "note"}


def test_report_writes_sarif_file(tmp_path):
    from weakspot import report
    with Shop() as shop:
        result = active(shop.url, include_post=True)
    report.write(tmp_path / "r", [("demo", result)])
    assert json.loads((tmp_path / "r" / "report.sarif").read_text())["version"] == "2.1.0"


def test_sign_in_is_used_for_the_rest_of_the_scan():
    seen = {}
    def answer(m, p, a, h):
        if p == "/login" and m == "POST":
            return (200, {"Set-Cookie": "session=secret"}, "ok")
        seen[p] = h.get("Cookie", "")
        return (200, {}, '<a href="/dashboard">d</a>')
    with site(answer) as s:
        scan(s.url, run_active=True, rate=1000, login=(s.url + "login", {"user": "a", "pass": "b"}))
    assert any("session=secret" in v for v in seen.values())


def test_login_url_must_match_target(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with Shop() as shop:
        code = cli.main(["scan", shop.url, "--active",
                         "--login-url", "http://evil.example/login", "--login-data", "u=1", "--rate", "20"])
    assert code == 2
