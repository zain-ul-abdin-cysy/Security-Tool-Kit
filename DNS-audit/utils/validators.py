"""Domain input validation (DNS-only — no HTTP/SSRF concerns)."""

import ipaddress
import re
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

    try:
        ip = ipaddress.ip_address(host)
        raise ValidationError(f"Direct IP targets are not supported: {ip}")
    except ValueError:
        pass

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