"""Crumb & Co., a made-up bakery site for the demo.

`Shop(repaired=False)` is deliberately full of holes. `Shop(repaired=True)` is the same site
with every hole closed. It only listens on this computer (127.0.0.1), its database lives in
memory, and its "files", "passwords" and "user list" are invented text inside this module.
Never copy the unrepaired branches into a real site.
"""

from __future__ import annotations

import html
import json
import posixpath
import re
import secrets
import sqlite3
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, quote, urlsplit

FILES = {
    "/srv/shop/recipes/brioche.txt": "Brioche\n500 g flour, 6 eggs, 250 g butter. Rest overnight.",
    "/srv/shop/recipes/rye.txt": "Rye loaf\n400 g rye, 100 g starter, 9 g salt. Bake dark.",
    "/etc/passwd": "root:x:0:0:made-up demo data:/root:/bin/sh\nbaker:x:1000:1000::/home/baker:/bin/sh\n",
}
FAKE_ENV = "APP_KEY=not-a-real-key\nDB_PASSWORD=not-a-real-password\nMAIL_TOKEN=not-a-real-token\n"
CSS = """body{font:17px/1.5 Georgia,serif;margin:0;background:#fffaf0;color:#33211a}
header{background:#33211a;color:#fffaf0;padding:20px 32px}header a{color:#ffd9a0;margin-right:18px}
main{padding:24px 32px;max-width:720px}input,button{font:inherit;padding:6px 10px}"""


class Handler(BaseHTTPRequestHandler):
    server_version = "CrumbServer/2.4"
    sys_version = ""
    server: "ShopServer"

    def log_message(self, *args) -> None:
        pass

    def version_string(self) -> str:
        return "CrumbServer" if self.server.repaired else self.server_version

    # -- helpers ---------------------------------------------------------------
    def reply(self, status: int, body: str, kind: str = "text/html; charset=utf-8", extra: tuple = ()) -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        if self.server.repaired:
            self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; "
                             "base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def page(self, title: str, content: str, status: int = 200, extra: tuple = ()) -> None:
        self.reply(status, f"""<!doctype html><html lang="en"><head><title>{html.escape(title)}</title>
<link rel="stylesheet" href="/style.css"></head><body><header><h1>Crumb &amp; Co.</h1>
<a href="/">Shop</a><a href="/search?q=rye">Search</a><a href="/recipe?file=brioche.txt">Recipes</a>
<a href="/card?message=Happy+birthday">Gift card</a><a href="/uploads/">Photos</a>
<a href="/login">Sign in</a><a href="/go?next=/">Home</a><a href="/logout">Sign out</a></header>
<main><h2>{html.escape(title)}</h2>{content}</main></body></html>""", extra=extra)

    def query(self, sql: str, args: tuple = ()) -> list[tuple]:
        with self.server.lock:
            return self.server.db.execute(sql, args).fetchall()

    # -- routes ----------------------------------------------------------------
    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        args = dict(parse_qsl(parts.query, keep_blank_values=True))
        routes = {"/": self.home, "/product": self.product, "/search": self.search, "/recipe": self.recipe,
                  "/card": self.card, "/go": self.go, "/login": self.login_form, "/uploads/": self.uploads,
                  "/api/basket": self.basket, "/.env": self.env}
        if parts.path == "/style.css":
            return self.reply(200, CSS, "text/css")
        route = routes.get(parts.path)
        if route is None:
            return self.page("Not found", "<p>We don't bake that here.</p>", 404)
        try:
            route(args)
        except Exception:  # noqa: BLE001 - the demo shows what careless and careful error pages look like
            if self.server.repaired:
                self.page("Something went wrong", "<p>Please try again.</p>", 500)
            else:
                self.page("Error", f"<pre>{html.escape(traceback.format_exc())}</pre>", 500)

    def home(self, args: dict) -> None:
        items = "".join(f'<li><a href="/product?id={i}">{html.escape(n)}</a></li>'
                        for i, n in self.query("SELECT id, name FROM products"))
        flags = "; HttpOnly; SameSite=Lax" if self.server.repaired else ""
        self.page("Fresh today", f'<ul>{items}</ul><p><a href="/api/basket">Your basket</a></p>',
                  extra=(("Set-Cookie", f"session={secrets.token_hex(8)}; Path=/{flags}"),))

    def product(self, args: dict) -> None:
        wanted = args.get("id", "1")
        if self.server.repaired:
            rows = self.query("SELECT name, price FROM products WHERE id = ?", (wanted,))
        else:
            try:  # hides the error, so only a true/false comparison reveals the hole
                rows = self.query(f"SELECT name, price FROM products WHERE id = {wanted}")
            except sqlite3.Error:
                rows = []
        if not rows:
            return self.page("Sold out", "<p>No such product.</p>", 404)
        self.page(rows[0][0], f"<p>{rows[0][1]} kr</p>")

    def search(self, args: dict) -> None:
        q = args.get("q", "")
        if self.server.repaired:
            rows = self.query("SELECT name FROM products WHERE name LIKE ?", (f"%{q}%",))
            shown = html.escape(q)
        else:
            rows = self.query(f"SELECT name FROM products WHERE name LIKE '%{q}%'")
            shown = q
        found = "".join(f"<li>{html.escape(r[0])}</li>" for r in rows)
        self.page("Search", f'<form action="/search"><input name="q"><button>Search</button></form>'
                            f"<p>Results for {shown}</p><ul>{found}</ul>")

    def recipe(self, args: dict) -> None:
        folder = "/srv/shop/recipes/"
        path = posixpath.normpath(posixpath.join(folder, args.get("file", "")))
        if self.server.repaired and not path.startswith(folder):
            path = ""
        text = FILES.get(path)
        if text is None:
            return self.page("Recipe not found", "<p>Try another one.</p>", 404)
        self.page("Recipe", f"<pre>{html.escape(text)}</pre>")

    def card(self, args: dict) -> None:
        text = args.get("message", "")
        if not self.server.repaired:  # stands in for a template engine: it only knows multiplication
            text = re.sub(r"\{\{\s*(\d{1,6})\s*\*\s*(\d{1,6})\s*\}\}", lambda m: str(int(m[1]) * int(m[2])), text)
        self.page("Gift card", f"<blockquote>{html.escape(text)}</blockquote>")

    def go(self, args: dict) -> None:
        target = args.get("next", "/")
        if self.server.repaired and not re.fullmatch(r"/(?![/\\])[\w/?=&.-]*", target):
            target = "/"
        self.reply(302, "", extra=(("Location", quote(target, safe="/:?=&%.-_~#")),))

    def login_form(self, args: dict) -> None:
        token, extra = "", ()
        if self.server.repaired:
            value = secrets.token_hex(16)
            token = f'<input type="hidden" name="csrf_token" value="{value}">'
            extra = (("Set-Cookie", f"csrf={value}; Path=/; HttpOnly; SameSite=Strict"),)
        self.page("Sign in", f'<form method="post" action="/login">{token}<input name="user">'
                             '<input name="pass" type="password"><button>Sign in</button></form>', extra=extra)

    def do_POST(self) -> None:
        size = min(int(self.headers.get("Content-Length") or 0), 10_000)
        args = dict(parse_qsl(self.rfile.read(size).decode("utf-8", "replace"), keep_blank_values=True))
        if urlsplit(self.path).path != "/login":
            return self.page("Not found", "", 404)
        user, word = args.get("user", ""), args.get("pass", "")
        if self.server.repaired:
            cookies = dict(c.strip().partition("=")[::2] for c in self.headers.get("Cookie", "").split(";"))
            if not args.get("csrf_token") or not secrets.compare_digest(
                    args["csrf_token"].encode(), cookies.get("csrf", "").encode()):
                return self.page("Please try again", "<p>That form had expired.</p>", 403)
            rows = self.query("SELECT 1 FROM users WHERE name = ? AND word = ?", (user, word))
        else:
            try:
                rows = self.query(f"SELECT 1 FROM users WHERE name = '{user}' AND word = '{word}'")
            except sqlite3.Error as exc:
                return self.page("Error", f"<pre>sqlite3.{type(exc).__name__}: {html.escape(str(exc))}</pre>", 500)
        self.page("Sign in", "<p>Welcome back.</p>" if rows else "<p>Wrong name or password.</p>")

    def uploads(self, args: dict) -> None:
        if self.server.repaired:
            return self.page("Photos", "<p>Ask us in the shop.</p>")
        self.reply(200, "<html><head><title>Index of /uploads/</title></head><body>"
                        "<a href='staff-rota.pdf'>staff-rota.pdf</a></body></html>")

    def basket(self, args: dict) -> None:
        extra = ()
        if not self.server.repaired and self.headers.get("Origin"):
            extra = (("Access-Control-Allow-Origin", self.headers["Origin"]),
                     ("Access-Control-Allow-Credentials", "true"))
        self.reply(200, json.dumps({"items": ["Rye loaf"]}), "application/json", extra)

    def env(self, args: dict) -> None:
        if self.server.repaired:
            return self.page("Not found", "", 404)
        self.reply(200, FAKE_ENV, "text/plain")


class ShopServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int, repaired: bool) -> None:
        super().__init__(("127.0.0.1", port), Handler)
        self.repaired = repaired
        self.lock = threading.Lock()
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.executescript("""CREATE TABLE products(id INTEGER, name TEXT, price INTEGER);
            INSERT INTO products VALUES (1,'Rye loaf',62),(2,'Brioche',48),(3,'Cardamom bun',34);
            CREATE TABLE users(name TEXT, word TEXT); INSERT INTO users VALUES ('demo','demo-only');""")


class Shop:
    """Runs the bakery on a free local port for as long as the `with` block lasts."""

    def __init__(self, repaired: bool = False, port: int = 0) -> None:
        self.server = ShopServer(port, repaired)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/"

    def __enter__(self) -> "Shop":
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.server.db.close()
