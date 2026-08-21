"""Who is allowed past Gate A, and how we decide where a request came from.

Kept apart from `main` because the interesting part is not the matching — it is
working out the caller's address at all, which depends on how the lab is
reached. Getting that wrong doesn't error, it just silently allow-lists nobody
(or everybody), so it is worth being able to read on its own.
"""
from __future__ import annotations

import ipaddress
import logging
from typing import List, Set

from . import config

logger = logging.getLogger("gauntlet.allowlist")

#: Live allow-list. Seeded from ALLOWLIST_IPS, edited at /admin/allowlist.
#: Entries are plain addresses or CIDRs, kept as text so the admin page can show
#: exactly what was typed.
_entries: Set[str] = set()


def _seed() -> None:
    for raw in (config.ALLOWLIST_IPS or "").replace("\n", ",").split(","):
        entry = raw.strip()
        if entry:
            _entries.add(entry)


_seed()


def entries() -> List[str]:
    return sorted(_entries)


def replace(raw: str) -> List[str]:
    """Replace the whole list from free text (commas or newlines).

    Replace rather than merge: the admin page shows the list in a textarea, so
    deleting a line there has to actually delete it.
    """
    _entries.clear()
    for candidate in (raw or "").replace("\n", ",").split(","):
        entry = candidate.strip()
        if not entry:
            continue
        if _parse(entry) is None:
            logger.warning("ignoring unparseable allow-list entry: %r", entry)
            continue
        _entries.add(entry)
    return entries()


def _parse(entry: str):
    """An entry as a network, or None when it is neither an address nor a CIDR."""
    try:
        return ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return None


def client_ip(request) -> str:
    """The caller's address, as this lab is willing to believe it.

    Two very different situations:

    * Direct on the scan network — the socket peer IS the scanner container
      (172.19.0.x), which is the only setup where allow-listing distinguishes
      the scanner from anyone else. This is the default and the recommended way
      to run the lab.
    * Behind a Cloudflare tunnel — every request arrives from Cloudflare's edge,
      so the peer is useless and we have to trust a forwarded header. Opt-in via
      TRUST_PROXY_HEADER, because trusting a client-supplied header by default
      would let anyone claim to be allow-listed by sending one.
    """
    if config.TRUST_PROXY_HEADER:
        forwarded = (request.headers.get("cf-connecting-ip") or "").strip()
        if not forwarded:
            # First hop is the original client; the rest are proxies.
            chain = (request.headers.get("x-forwarded-for") or "").split(",")
            forwarded = chain[0].strip()
        if forwarded:
            return forwarded
    return getattr(getattr(request, "client", None), "host", "") or ""


def is_allowed(ip: str) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for entry in _entries:
        network = _parse(entry)
        if network is not None and addr in network:
            return True
    return False
