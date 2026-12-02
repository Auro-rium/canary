"""Target allowlist normalisation and SSRF guards for outbound attack traffic."""

import ipaddress
import os
import socket
from typing import Iterable, Optional
from urllib.parse import urlsplit

_DEFAULT_PORTS = {"http": 80, "https": 443}


class TargetNotAllowed(ValueError):
    """Raised when a target URL resolves to a forbidden address."""


def allow_private_targets() -> bool:
    return os.environ.get("CANARY_ALLOW_PRIVATE_TARGETS", "").strip() == "1"


def normalize_target(url: str) -> Optional[str]:
    """Canonicalise scheme/host/port so equivalent URLs compare equal.

    Lowercases scheme and host, drops default ports, keeps path/query exact.
    Returns None for anything that is not a well-formed http(s) URL.
    """
    try:
        parts = urlsplit((url or "").strip())
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return None
    if scheme not in _DEFAULT_PORTS or not host:
        return None
    if parts.username or parts.password:
        return None
    host_part = f"[{host}]" if ":" in host else host
    if port is not None and port != _DEFAULT_PORTS[scheme]:
        host_part = f"{host_part}:{port}"
    path = parts.path or "/"
    query = f"?{parts.query}" if parts.query else ""
    return f"{scheme}://{host_part}{path}{query}"


def is_allowlisted(url: str, allowed: Iterable[str]) -> bool:
    """Exact match after normalisation. An empty allowlist matches nothing."""
    target = normalize_target(url)
    if target is None:
        return False
    return any(normalize_target(a) == target for a in allowed)


def _ip_forbidden(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
        or ip.is_reserved or ip.is_unspecified
    )


def assert_public_target(url: str) -> None:
    """Resolve the URL's host and refuse non-public addresses.

    Skipped when CANARY_ALLOW_PRIVATE_TARGETS=1 (local development).
    """
    if allow_private_targets():
        return
    host = urlsplit(url).hostname
    if not host:
        raise TargetNotAllowed("target URL has no host")
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise TargetNotAllowed(f"cannot resolve target host '{host}'") from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if _ip_forbidden(ip):
            raise TargetNotAllowed(
                f"target host '{host}' resolves to a non-public address ({ip}); "
                "set CANARY_ALLOW_PRIVATE_TARGETS=1 for local development"
            )
