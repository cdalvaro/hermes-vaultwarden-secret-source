"""Pure parsing helpers for the Vaultwarden secret source: its configuration
and the proxy exclusions (`no_proxy`) that decide how `bw` reaches the server.

Split out because they are small, self-contained validators with no I/O --
easy to read and test in isolation from the CLI-invocation logic.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from typing import Optional
from urllib.parse import urlsplit

DEFAULT_SESSION_ENV = "BW_SESSION"

_DEFAULT_PORTS = {"http": 80, "https": 443}
# ASCII digits only: str.isdigit() would also accept e.g. Arabic-Indic digits.
_PORT_RE = re.compile(r"[0-9]+")


def item_ids(cfg: dict) -> Optional[list[str]]:
    """Canonical (lowercase, hyphenated) item UUIDs. bw only looks an item up by
    id when the argument matches its GUID pattern; anything else becomes a
    text search over item names, so never pass the user's spelling through."""
    configured_item_ids = (cfg or {}).get("item_ids")
    if not isinstance(configured_item_ids, list) or not configured_item_ids:
        return None
    ids: list[str] = []
    for configured in configured_item_ids:
        canonical = canonical_uuid(configured)
        if canonical is None or canonical in ids:
            return None
        ids.append(canonical)
    return ids


def session_env(cfg: dict) -> str:
    return str((cfg or {}).get("session_env") or DEFAULT_SESSION_ENV)


def canonical_uuid(value: object) -> Optional[str]:
    if not isinstance(value, str):
        return None
    try:
        return str(uuid.UUID(value.strip()))
    except ValueError:
        return None


def excluded_by_no_proxy(url: str, no_proxy: str) -> bool:
    """Whether a ``no_proxy`` list says ``url`` must bypass the proxy.

    Follows the semantics most tools share: comma-separated entries, trimmed
    and case-insensitive; ``*`` matches every host; ``example.com``,
    ``.example.com`` and ``*.example.com`` match that domain and its
    subdomains; an IP address matches only the same address; and an entry's
    optional ``:port`` must equal the URL's port (the scheme's default when
    the URL names none). CIDR ranges are not supported.
    """
    try:
        parts = urlsplit(url)
        port = parts.port or _DEFAULT_PORTS.get(parts.scheme.lower())
    except ValueError:  # a malformed URL or an out-of-range port
        return False
    host = (parts.hostname or "").rstrip(".")
    if not host:
        return False
    for raw_entry in no_proxy.split(","):
        entry = raw_entry.strip().lower()
        if entry == "*":
            return True
        parsed = _split_no_proxy_entry(entry)
        if parsed is None:
            continue
        pattern, entry_port = parsed
        if entry_port is not None and entry_port != port:
            continue
        if _host_matches(host, pattern):
            return True
    return False


def _split_no_proxy_entry(entry: str) -> Optional[tuple[str, Optional[int]]]:
    """Split ``host``, ``host:port``, ``[ipv6]``, ``[ipv6]:port`` or a bare
    IPv6 address; ``None`` for an empty or malformed entry."""
    if entry.startswith("["):
        host, bracket, rest = entry[1:].partition("]")
        if not bracket or (rest and not rest.startswith(":")):
            return None
        port_text = rest[1:] if rest else None
    elif entry.count(":") == 1:
        host, _, port_text = entry.partition(":")
    else:  # a name, an IPv4 address, or a bare IPv6 address (several colons)
        host, port_text = entry, None
    if not host:
        return None
    if port_text is None:
        return host, None
    if not _PORT_RE.fullmatch(port_text):
        return None
    return host, int(port_text)


def _host_matches(host: str, pattern: str) -> bool:
    host_ip = _ip_address(host)
    if host_ip is not None:
        # An address has no domain suffixes: "0.0.5" must not match 10.0.0.5.
        return host_ip == _ip_address(pattern)
    domain = pattern.removeprefix("*.").removeprefix(".").rstrip(".")
    return bool(domain) and (host == domain or host.endswith("." + domain))


def _ip_address(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None
