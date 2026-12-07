"""Pure parsing helpers for the Vaultwarden secret source: its configuration
and the proxy exclusions (`no_proxy`) that decide how `bw` reaches the server.

Split out because they are small, self-contained validators with no I/O --
easy to read and test in isolation from the CLI-invocation logic.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from urllib.parse import urlsplit

DEFAULT_SESSION_ENV = "BW_SESSION"


# Fixed forever: every derived device id hangs off it, so changing it would make
# every deployment show up in Vaultwarden as a new device once more. It is
# uuid5(NAMESPACE_URL, "https://github.com/cdalvaro/hermes-vaultwarden-secret-source"),
# written as a literal so that renaming the repository can never change it.
DEVICE_ID_NAMESPACE = uuid.UUID("5fcaa76a-3790-5430-929c-1c8f0a75e5a1")

_DEFAULT_PORTS = {"http": 80, "https": 443}
# ASCII digits only: str.isdigit() would also accept e.g. Arabic-Indic digits.
_PORT_RE = re.compile(r"[0-9]+")


def item_ids(cfg: dict) -> list[str] | None:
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


def device_id_is_valid(cfg: dict) -> bool:
    """``device_id`` is optional, but when it is set it must be a UUID."""
    configured = (cfg or {}).get("device_id")
    return configured in (None, "") or canonical_uuid(configured) is not None


def device_id(cfg: dict, server_url: str, client_id: str) -> str:
    """The id bw presents to Vaultwarden as its device. The same value on every
    bootstrap keeps Vaultwarden from registering a new device (and mailing a
    "new device logged in" notice) each time the CLI state is wiped. Defaults
    to a value derived from the server and the API client id; ``device_id``
    overrides it."""
    configured = canonical_uuid((cfg or {}).get("device_id"))
    if configured:
        return configured
    return str(uuid.uuid5(DEVICE_ID_NAMESPACE, f"{server_url.rstrip('/')}|{client_id}"))


def session_env(cfg: dict) -> str:
    return str((cfg or {}).get("session_env") or DEFAULT_SESSION_ENV)


def canonical_uuid(value: object) -> str | None:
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


def _split_no_proxy_entry(entry: str) -> tuple[str, int | None] | None:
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
