"""Signed cookies for the two things this lab has to remember.

`session`      — signed in. Also what a RECORDED session replays, so it has to
                 survive being captured in one browser and replayed in another:
                 no IP binding, no user-agent binding, a long default TTL.
`half_session` — passed the password, still owes an OTP. Its whole job is to let
                 stage 2 render at the SAME url as stage 1.

HMAC-signed rather than a random id in a dict, so a replayed session keeps
working across a lab restart when SECRET_KEY is pinned. Nothing here is a
security control; it is a realistic-looking opaque token.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Optional

from . import config

_KEY = (config.SECRET_KEY or secrets.token_hex(32)).encode()


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def mint(payload: dict, ttl_seconds: int) -> str:
    body = dict(payload)
    body["exp"] = int(time.time()) + ttl_seconds
    raw = json.dumps(body, separators=(",", ":"), sort_keys=True).encode()
    sig = hmac.new(_KEY, raw, hashlib.sha256).digest()[:16]
    return f"{_b64(raw)}.{_b64(sig)}"


def read(token: Optional[str]) -> Optional[dict]:
    """The payload, or None when absent, tampered with, or expired."""
    if not token or "." not in token:
        return None
    encoded, _, signature = token.partition(".")
    try:
        raw = _unb64(encoded)
        expected = hmac.new(_KEY, raw, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(expected, _unb64(signature)):
            return None
        body = json.loads(raw)
    except (ValueError, TypeError, json.JSONDecodeError):
        return None
    if int(body.get("exp", 0)) < int(time.time()):
        return None
    return body
