"""Writes findings as SARIF 2.1.0, which GitHub code scanning and many CI tools read."""

from __future__ import annotations

from . import __version__
from .findings import KINDS, SEVERITIES
from .scanner import Result

# SARIF has three levels; map our five onto them.
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "warning", "info": "note"}


def build(results: list[tuple[str, Result]]) -> dict:
    rules, runs_results = {}, []
    for _, result in results:
        for f in result.findings:
            k = KINDS[f.kind]
            rules.setdefault(f.kind, {
                "id": f.kind, "name": k.title,
                "shortDescription": {"text": k.title},
                "fullDescription": {"text": k.risk},
                "help": {"text": f"{k.risk}\n\nFix: {k.fix}"},
                "properties": {"security-severity": {"critical": "9.5", "high": "8.0", "medium": "5.5",
                               "low": "3.0", "info": "0.0"}[k.severity], "cwe": f"CWE-{k.cwe}", "owasp": k.owasp,
                               "tags": ["security", k.owasp]},
                "defaultConfiguration": {"level": LEVEL[k.severity]}})
            runs_results.append({
                "ruleId": f.kind, "level": LEVEL[f.severity],
                "message": {"text": f"{k.title} at {f.method} {f.path}" + (f" ({f.param})" if f.param else "")
                            + f". {f.evidence}"},
                "locations": [{"physicalLocation": {"artifactLocation": {
                    "uri": f.path.lstrip("/") or "/", "uriBaseId": "SITEROOT"}}}],
                "properties": {"severity": f.severity, "confidence": f.confidence, "target": result.target}})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "WeakSpot", "version": __version__,
                     "informationUri": "https://github.com/velutinous/weakspot",
                     "rules": list(rules.values())}},
            "results": runs_results,
            "originalUriBaseIds": {"SITEROOT": {"uri": results[0][1].target if results else "/"}}}]}
