"""Runs a scan from start to finish and returns its result."""

from __future__ import annotations

import ssl
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import __version__, active, passive
from .client import Client, Origin, ScanStopped, TargetError
from .crawl import SiteMap, crawl
from .findings import SEVERITIES, Finding
from .permission import check_permission


class PermissionRefused(Exception):
    pass


@dataclass
class Result:
    target: str
    mode: str
    started: str
    seconds: float = 0.0
    permission: str = ""
    pages: list[str] = field(default_factory=list)
    inputs: list[str] = field(default_factory=list)
    not_tested: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    requests: list[dict] = field(default_factory=list)
    complete: bool = True

    def counts(self) -> dict[str, int]:
        seen = Counter(f.severity for f in self.findings)
        return {s: seen[s] for s in reversed(SEVERITIES)}

    def to_dict(self) -> dict:
        return {"tool": "weakspot", "version": __version__, "target": self.target, "mode": self.mode,
                "started": self.started, "seconds": round(self.seconds, 2), "complete": self.complete,
                "permission": self.permission, "counts": self.counts(), "pages": self.pages,
                "inputs": self.inputs, "not_tested": self.not_tested, "notes": self.notes,
                "findings": [f.to_dict() for f in self.findings], "requests": self.requests}


def merge(findings: list[Finding]) -> list[Finding]:
    """One entry per weakness. Site-wide ones list their other pages instead of repeating."""
    per_place = {"sql-injection", "xss", "template-injection", "path-traversal", "open-redirect",
                 "exposed-file", "cors-credentials", "csrf"}
    out: dict[tuple, Finding] = {}
    for f in findings:
        key = (f.kind, f.path, f.param, f.method) if f.kind in per_place else (f.kind, f.param, f.evidence)
        if key not in out:
            out[key] = f
        elif f.path != out[key].path and f.path not in out[key].also_at:
            out[key].also_at.append(f.path)
    return sorted(out.values(), key=lambda f: (-f.rank, f.kind, f.path, f.param))


def scan(url: str, *, run_active: bool = False, include_post: bool = False, rate: float = 5.0,
         max_pages: int = 40, max_requests: int = 600, headers: dict[str, str] | None = None,
         on_event=lambda text: None) -> Result:
    client = Client(Origin.parse(url), rate=rate, max_requests=max_requests, extra_headers=headers or {})
    result = Result(url, "active" if run_active else "passive",
                    datetime.now(timezone.utc).isoformat(timespec="seconds"), requests=client.log)
    clock = time.monotonic()
    found: list[Finding] = []
    site = SiteMap()

    def add(item: Finding) -> None:
        item.at_request = len(client.log)
        found.append(item)
        on_event(f"  found: {item.severity:<8} {item.kind} at {item.path}" + (f" ({item.param})" if item.param else ""))

    try:
        if run_active:
            allowed, result.permission = check_permission(client)
            if not allowed:
                raise PermissionRefused(result.permission)
            on_event(f"Permission: {result.permission}")
        on_event("Reading pages")
        crawl(client, url, max_pages, site)
        if not site.pages:
            raise TargetError(f"{client.origin} did not answer")
        for item in passive.run(client, site):
            item.at_request = len(client.log)
            found.append(item)
        on_event(f"Read {len(site.pages)} pages, found {len(site.points)} places that take input")
        if run_active:
            on_event("Testing inputs")
            active.run(client, site, include_post, add)
    except ssl.SSLCertVerificationError as exc:
        if run_active and not result.permission:
            raise PermissionRefused("The HTTPS certificate is not trusted, so permission could not be checked") from exc
        found.append(Finding("tls-invalid", "/", f"Certificate check failed: {exc.verify_message}"))
        result.notes.append("Nothing else was checked, because the connection could not be trusted.")
        result.complete = False
    except ScanStopped as exc:
        result.notes.append(f"{exc}. Results are partial.")
        result.complete = False
    result.pages = sorted({passive.path_of(r.url) for r, _ in site.pages})
    result.inputs = [f"{p.method} {p.path}: {', '.join(p.fields)}" for p in site.points]
    result.not_tested = [f"{p} (could change data or sign out)" for p in sorted(set(site.skipped))]
    if run_active and not include_post:
        result.not_tested += [f"{p.path} (sends a form; add --include-post-forms)" for p in site.points if p.method == "POST"]
    result.findings = merge(found)
    result.seconds = time.monotonic() - clock
    return result
