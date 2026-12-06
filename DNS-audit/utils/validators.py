"""Domain input validation (DNS-only — no HTTP/SSRF concerns)."""

import ipaddress
import re
import socket
from urllib.parse import urlparse

from utils.logger import get_logger

log = get_logger("validators")

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9\u00a1-\uffff-]{1,63}"
    r"(?<!-)\.(?!-)[A-Za-z0-9\u00a1-\uffff-]{1,63}(?<!-)"
    r"(\.[A-Za-z0-9\u00a1-\uffff-]{1,63})*$"
)

# Optional allowlist (None means "no restriction, but caller takes responsibility").
_ALLOWLIST: set[str] | None = None


def set_allowlist(domains: list[str] | None) -> None:
    """Configure optional authorized-domain allowlist (suffix match)."""
    global _ALLOWLIST
    _ALLOWLIST = {d.lower().strip().rstrip(".") for d in domains} if domains else None


class ValidationError(ValueError):
    pass


def normalize_target(raw: str) -> str:
    """Return a clean FQDN from a URL or domain string."""
    if not raw or not raw.strip():
        raise ValidationError("Target is empty.")

    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw

    parsed = urlparse(raw)
    if not parsed.netloc:
        raise ValidationError(f"Could not parse a host from: {raw!r}")

    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise ValidationError("Hostname is empty after normalization.")

    # FIXED: Correctly check if the host is an IP address and raise immediately
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValidationError(f"Direct IP targets are not supported: {ip}")

    if "." not in host:
        raise ValidationError(f"Not a fully-qualified domain: {host!r}")

    if not _DOMAIN_RE.match(host):
        raise ValidationError(f"Invalid domain syntax: {host!r}")

    if _ALLOWLIST is not None and not any(
        host == a or host.endswith("." + a) for a in _ALLOWLIST
    ):
        raise ValidationError(
            f"Target {host!r} is not in the configured allowlist."
        )

    return host


# ---------------- SSRF / safe-fetch guard ----------------

def _is_forbidden_ip(ip: ipaddress._BaseAddress) -> bool:
    return (
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_multicast or ip.is_reserved or ip.is_unspecified
    )


def is_safe_ip(ip_str: str) -> bool:
    """Return True if the IP is a globally routable unicast address."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return not _is_forbidden_ip(ip)


def assert_safe_for_fetch(host_or_url: str, resolver=None) -> list[str]:
    """Resolve a host and raise if any address is private/loopback.

    Returns the list of resolved IPs (all validated safe).
    Raises ValidationError on failure.
    """
    if "://" in host_or_url:
        host = urlparse(host_or_url).hostname or ""
    else:
        host = host_or_url
    if not host:
        raise ValidationError("Empty host for safe fetch.")

    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ValidationError(f"Could not resolve {host!r} for safe fetch: {exc}")

    ips = []
    for info in infos:
        addr = info[4][0]
        if not is_safe_ip(addr):
            raise ValidationError(
                f"Refusing to fetch {host!r}: resolves to restricted address {addr}."
            )
        ips.append(addr)
    if not ips:
        raise ValidationError(f"No addresses resolved for {host!r}.")
    return ips