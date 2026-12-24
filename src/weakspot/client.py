"""HTTP client that can only talk to one origin, slowly, and keeps a log of what it sent."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import quote, urlencode, urljoin, urlsplit

from . import __version__

USER_AGENT = f"WeakSpot/{__version__} (authorised security scan)"
MAX_BODY = 1_000_000


class ScanStopped(Exception):
    """The scan must not go on (budget spent, or the site is struggling)."""


class TargetError(Exception):
    """The target cannot be scanned at all."""


@dataclass(frozen=True)
class Origin:
    scheme: str
    host: str
    port: int

    @classmethod
    def parse(cls, url: str) -> "Origin":
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise TargetError("Give a full address that starts with http:// or https://")
        if parts.username or parts.password:
            raise TargetError("Do not put a username or password in the address")
        try:
            port = parts.port
        except ValueError as exc:
            raise TargetError(f"Bad port in address: {exc}") from exc
        return cls(parts.scheme, parts.hostname.lower(), port or (443 if parts.scheme == "https" else 80))

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        default = 443 if self.scheme == "https" else 80
        return f"{self.scheme}://{host}" + ("" if self.port == default else f":{self.port}")

    def contains(self, url: str) -> bool:
        try:
            return Origin.parse(url) == self
        except TargetError:
            return False


@dataclass
class Response:
    url: str
    status: int
    headers: list[tuple[str, str]]
    body: str
    method: str = "GET"

    def header(self, name: str) -> str:
        return ", ".join(v for k, v in self.headers if k.lower() == name.lower())

    def header_list(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k.lower() == name.lower()]

    @property
    def is_html(self) -> bool:
        return "html" in self.header("content-type").lower()

    @property
    def location(self) -> str:
        """Absolute redirect target, or an empty string when this is not a redirect."""
        target = self.header("location")
        return urljoin(self.url, target) if target and 300 <= self.status < 400 else ""


@dataclass
class Client:
    origin: Origin
    rate: float = 5.0
    max_requests: int = 600
    timeout: float = 10.0
    extra_headers: dict[str, str] = field(default_factory=dict)
    log: list[dict] = field(default_factory=list)
    cookies: dict[str, str] = field(default_factory=dict)
    tls_expires: float | None = None

    def __post_init__(self) -> None:
        self._last = 0.0
        self._failures = 0
        try:
            found = socket.getaddrinfo(self.origin.host, self.origin.port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError) as exc:
            raise TargetError(f"Cannot find {self.origin.host}: {exc}") from exc
        # Resolve once and keep that address, so a DNS change mid-scan cannot move us to another machine.
        self.addresses = list(dict.fromkeys(item[4][0] for item in found))
        self.address = self.addresses[0]

    @property
    def is_loopback(self) -> bool:
        return all(ipaddress.ip_address(a.split("%")[0]).is_loopback for a in self.addresses)

    def _connect(self) -> http.client.HTTPConnection:
        sock = socket.create_connection((self.address, self.origin.port), self.timeout)
        if self.origin.scheme == "https":
            context = ssl.create_default_context()
            try:
                sock = context.wrap_socket(sock, server_hostname=self.origin.host)
            except BaseException:
                sock.close()
                raise
            cert = sock.getpeercert() or {}
            if cert.get("notAfter"):
                self.tls_expires = ssl.cert_time_to_seconds(cert["notAfter"])
        conn = http.client.HTTPConnection(self.origin.host, self.origin.port, timeout=self.timeout)
        conn.sock = sock
        return conn

    def request(self, method: str, url: str, *, params: dict[str, str] | None = None,
                data: dict[str, str] | None = None, headers: dict[str, str] | None = None,
                why: str = "") -> Response:
        """Send one request. Redirects are returned, never followed."""
        if params is not None:
            url = url.split("?")[0] + ("?" + urlencode(params) if params else "")
        url = url.split("#")[0]
        if not self.origin.contains(url):
            raise ValueError(f"Refusing to leave {self.origin}: {url}")
        if len(self.log) >= self.max_requests:
            raise ScanStopped(f"Reached the limit of {self.max_requests} requests")
        wait = self._last + 1 / self.rate - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()

        parts = urlsplit(url)
        path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
        if parts.query:
            path += "?" + quote(parts.query, safe="/?%:@!$&'()*+,;=-._~")
        send = {"Host": str(self.origin).split("://")[1], "User-Agent": USER_AGENT,
                "Accept": "text/html,*/*;q=0.8", "Accept-Encoding": "identity", "Connection": "close"}
        if self.cookies:
            send["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        send.update(self.extra_headers)
        send.update(headers or {})
        payload = None
        if data is not None:
            payload = urlencode(data).encode()
            send["Content-Type"] = "application/x-www-form-urlencoded"

        entry = {"method": method, "path": path, "why": why, "status": 0}
        self.log.append(entry)
        conn = None
        try:
            conn = self._connect()
            conn.request(method, path, body=payload, headers=send)
            raw = conn.getresponse()
            body = raw.read(MAX_BODY)
            charset = raw.headers.get_content_charset() or "utf-8"
            try:
                text = body.decode(charset, "replace")
            except LookupError:
                text = body.decode("utf-8", "replace")
            response = Response(url, raw.status, raw.getheaders(), text, method)
        except ssl.SSLCertVerificationError:
            raise
        except (OSError, http.client.HTTPException) as exc:
            self._failures += 1
            entry["error"] = type(exc).__name__
            if self._failures >= 5:
                raise ScanStopped("The site stopped answering, so the scan stopped too") from exc
            return Response(url, 0, [], "", method)
        finally:
            if conn:
                conn.close()
        self._failures = 0
        entry["status"] = response.status
        if response.status in (429, 503):
            raise ScanStopped(f"The site answered {response.status} (too busy), so the scan stopped")
        for item in response.header_list("set-cookie"):
            name, _, value = item.split(";")[0].partition("=")
            self.cookies[name.strip()] = value.strip()
        return response

    def get(self, url: str, **kw) -> Response:
        return self.request("GET", url, **kw)
