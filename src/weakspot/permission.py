"""Proof that the person running an active scan controls the site.

`weakspot authorize` gives a token that is tied to one host. The person puts it in a file
on that site. Active checks read the file back first, every time, and refuse without it.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from pathlib import Path

from .client import Client, Origin

VERIFY_PATH = "/.well-known/weakspot-verify.txt"


def _secret() -> bytes:
    home = Path(os.environ.get("WEAKSPOT_HOME") or Path.home() / ".weakspot")
    path = home / "secret"
    if not path.exists():
        home.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "w") as handle:
                handle.write(secrets.token_hex(32))
    return path.read_text().strip().encode()


def token_for(origin: Origin) -> str:
    digest = hmac.new(_secret(), str(origin).encode(), hashlib.sha256).hexdigest()
    return f"weakspot-verify={digest[:40]}"


def check_permission(client: Client) -> tuple[bool, str]:
    """Return (allowed, reason). Only a site on this same computer is allowed without a token."""
    if client.is_loopback:
        return True, "The site runs on this computer"
    response = client.get(str(client.origin) + VERIFY_PATH, why="Check permission file")
    if response.status == 200 and hmac.compare_digest(
            response.body.strip().encode(), token_for(client.origin).encode()):
        return True, f"Permission file found at {VERIFY_PATH}"
    return False, f"No valid permission file at {client.origin}{VERIFY_PATH}"
