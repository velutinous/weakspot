"""Reads pages and collects links, forms and the inputs worth testing."""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit

from .client import Client, Response

# Links and forms that could change something or end a session are never touched.
RISKY = re.compile(r"log-?out|sign-?out|delete|remove|destroy|unsubscribe|cancel|checkout|pay(ment)?\b|"
                   r"purchase|order|transfer|reset|password|deactivate|uninstall", re.I)
TOKENISH = re.compile(r"csrf|xsrf|token|nonce|authenticity|__requestverification", re.I)
SKIP_EXT = re.compile(r"\.(png|jpe?g|gif|webp|svg|ico|css|js|mjs|woff2?|ttf|pdf|zip|gz|mp[34]|webm)$", re.I)


@dataclass
class Form:
    page: str
    action: str
    method: str
    fields: dict[str, str] = field(default_factory=dict)
    kinds: dict[str, str] = field(default_factory=dict)


@dataclass
class InputPoint:
    """One place where the site accepts input: a URL or form action, and its fields."""
    method: str
    url: str
    fields: dict[str, str]

    @property
    def path(self) -> str:
        return urlsplit(self.url).path or "/"

    def testable(self) -> list[str]:
        return [name for name in self.fields if not TOKENISH.search(name)]


class PageParser(HTMLParser):
    def __init__(self, url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.url = url
        self.links: list[str] = []
        self.forms: list[Form] = []
        self.resources: list[tuple[str, str, dict]] = []
        self.tags: set[str] = set()
        self.attrs: set[str] = set()
        self._form: Form | None = None
        self._base = url

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v or "" for k, v in attrs}
        self.tags.add(tag)
        self.attrs.update(a)
        try:
            if tag == "base" and a.get("href"):
                self._base = urljoin(self.url, a["href"])
            elif tag == "a" and a.get("href"):
                self.links.append(urljoin(self._base, a["href"].strip()))
            elif tag in ("script", "img", "iframe", "source", "audio", "video") and a.get("src"):
                self.resources.append((tag, urljoin(self._base, a["src"].strip()), a))
            elif tag == "link" and a.get("href") and "stylesheet" in a.get("rel", "").lower():
                self.resources.append((tag, urljoin(self._base, a["href"].strip()), a))
            elif tag == "form":
                self._form = Form(self.url, urljoin(self._base, a.get("action", "") or self.url),
                                  (a.get("method") or "get").upper())
                self.forms.append(self._form)
        except ValueError:  # malformed address in the page
            return
        if tag in ("input", "textarea", "select") and self._form is not None and a.get("name"):
            kind = a.get("type", "text").lower() if tag == "input" else tag
            if kind not in ("file", "image", "reset"):
                self._form.fields[a["name"]] = a.get("value", "")
                self._form.kinds[a["name"]] = kind

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None


def parse(url: str, body: str) -> PageParser:
    page = PageParser(url)
    page.feed(body)
    page.close()
    return page


@dataclass
class SiteMap:
    pages: list[tuple[Response, PageParser | None]] = field(default_factory=list)
    points: list[InputPoint] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


def _sample(name: str, value: str, kind: str = "text") -> str:
    if value:
        return value
    return {"email": "test@example.com", "number": "1", "password": "weakspot-test"}.get(kind, "a")


def crawl(client: Client, start: str, max_pages: int, site: SiteMap) -> None:
    """Fill `site` from pages linked to `start`. What was read so far survives an early stop."""
    queue: deque[str] = deque([start.split("#")[0]])
    queued = set(queue)
    shapes: dict[tuple, int] = {}
    points: set[tuple] = set()

    def add_point(method: str, url: str, fields: dict[str, str]) -> None:
        key = (method, urlsplit(url).path, tuple(sorted(fields)))
        if fields and key not in points:
            points.add(key)
            site.points.append(InputPoint(method, url.split("?")[0].split("#")[0], fields))

    def enqueue(url: str) -> None:
        url = url.split("#")[0]
        if url in queued or not client.origin.contains(url):
            return
        parts = urlsplit(url)
        if RISKY.search(parts.path + "?" + parts.query):
            site.skipped.append(parts.path)
            queued.add(url)
            return
        if SKIP_EXT.search(parts.path):
            return
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        add_point("GET", url, {k: _sample(k, v) for k, v in query.items()})
        # A few examples of each page shape are enough: /product?id=1, 2, 3 are the same page.
        shape = (parts.path, tuple(sorted(query)))
        shapes[shape] = shapes.get(shape, 0) + 1
        if shapes[shape] <= 2:
            queued.add(url)
            queue.append(url)

    first = dict(parse_qsl(urlsplit(start).query, keep_blank_values=True))
    add_point("GET", start, {k: _sample(k, v) for k, v in first.items()})
    while queue and len(site.pages) < max_pages:
        url = queue.popleft()
        response = client.get(url, why="Read page")
        if response.location:
            enqueue(response.location)
        page = parse(url, response.body) if response.is_html else None
        if response.status:
            site.pages.append((response, page))
        if page is None:
            continue
        for link in page.links:
            enqueue(link)
        for form in page.forms:
            if not client.origin.contains(form.action):
                continue
            path = urlsplit(form.action).path
            if RISKY.search(path):
                site.skipped.append(path)
                continue
            fields = {k: _sample(k, v, form.kinds[k]) for k, v in form.fields.items()}
            add_point(form.method, form.action, fields)
