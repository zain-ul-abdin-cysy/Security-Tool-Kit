"""Shared DNS helpers."""

import math
import time
from collections import Counter
from datetime import datetime, timezone

import dns.resolver
import dns.exception

from config import DNS_TIMEOUT
from utils.logger import get_logger

log = get_logger("helpers")

_DNS_QUERY_COUNT = {"n": 0}
_DNS_MAX_QUERIES = 400


class DnsBudgetExceeded(Exception):
    pass


def make_resolver(nameservers=None) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = DNS_TIMEOUT
    resolver.lifetime = DNS_TIMEOUT
    if nameservers:
        resolver.nameservers = nameservers
    return resolver


def query(host, rtype, resolver=None):
    """Budgeted DNS query wrapper. Returns list of rdata strings or []."""
    _DNS_QUERY_COUNT["n"] += 1
    if _DNS_QUERY_COUNT["n"] > _DNS_MAX_QUERIES:
        raise DnsBudgetExceeded("Per-scan DNS query budget exceeded.")

    resolver = resolver or make_resolver()
    try:
        answer = resolver.resolve(host, rtype, raise_on_no_answer=False)
        if answer.rrset is None:
            return []
        return [r.to_text() for r in answer]
    except dns.resolver.NXDOMAIN:
        return []
    except dns.resolver.NoAnswer:
        return []
    except dns.resolver.NoNameservers:
        return []
    except dns.exception.Timeout:
        log.debug("DNS timeout: %s %s", host, rtype)
        return []
    except Exception as exc:  # noqa: BLE001
        log.debug("DNS error %s %s: %s", host, rtype, exc)
        return []


def get_raw_rrset(host, rtype, resolver=None):
    """Return the rrset object or None (used for DNSSEC fields)."""
    _DNS_QUERY_COUNT["n"] += 1
    if _DNS_QUERY_COUNT["n"] > _DNS_MAX_QUERIES:
        raise DnsBudgetExceeded("Per-scan DNS query budget exceeded.")
    resolver = resolver or make_resolver()
    try:
        answer = resolver.resolve(host, rtype, raise_on_no_answer=False)
        return answer.rrset
    except Exception:
        return None


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def reset_dns_budget() -> None:
    _DNS_QUERY_COUNT["n"] = 0