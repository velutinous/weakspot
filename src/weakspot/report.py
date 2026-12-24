"""Writes report.json and a single-file report.html that opens offline."""

from __future__ import annotations

import json
from importlib.resources import files
from pathlib import Path

from . import sarif
from .scanner import Result


def render(results: list[tuple[str, Result]]) -> str:
    data = json.dumps([{"label": label, **r.to_dict()} for label, r in results])
    # A scanned page must not be able to close our script tag or add markup of its own.
    data = data.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return files("weakspot").joinpath("report.html").read_text("utf-8").replace("/*DATA*/[]", data)


def write(folder: Path, results: list[tuple[str, Result]]) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "report.json").write_text(
        json.dumps([{"label": label, **r.to_dict()} for label, r in results], indent=2), "utf-8")
    import json as _json
    (folder / "report.sarif").write_text(_json.dumps(sarif.build(results), indent=2), "utf-8")
    path = folder / "report.html"
    path.write_text(render(results), "utf-8")
    return path
