"""Shared DNS helpers: centralized, budgeted, cached, thread-safe query engine."""

import math
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rdatatype
import dns.resolver

from config import (
    DNS_TIMEOUT, DNS_LIFETIME, DNS_RETRIES, DNS_MAX_QUERIES,
    DNS_CACHE_TTL, DNS_UDP_PAYLOAD,
)
from utils.logger import get_logger

log = get_logger("helpers")

# ---------------- Budget ----------------

class DnsBudgetExceeded(Exception):
    pass


class _QueryBudget:
    def __init__(self, limit: int):
        self.limit = limit
        self._count = 0
        self._lock = threading.Lock()

    def charge(self, n: int = 1) -> None:
        with self._lock:
            self._count += n
            if self._count > self.limit:
                raise DnsBudgetExceeded(
                    f"Per-scan DNS query budget exceeded ({self._count}/{self.limit})."
                )

    def used(self) -> int:
        with self._lock:
            return self._count

    def reset(self) -> None:
        with self._lock:
            self._count = 0


_BUDGET = _QueryBudget(DNS_MAX_QUERIES)


def reset_dns_budget() -> None:
    _BUDGET.reset()


def dns_queries_used() -> int:
    return _BUDGET.used()


# ---------------- Result model ----------------

@dataclass
class DnsResult:
    """Structured DNS query result.

    status is one of:
      - "ok"        — records present
      - "empty"     — NOERROR, no matching records (NODATA)
      - "nxdomain"  — domain does not exist
      - "timeout"   — query timed out
      - "servfail"  — server failure
      - "refused"   — query refused
      - "error"     — other error (message in `error`)
      - "budget"    — per-scan budget exceeded
    """
    host: str
    rtype: str
    status: str
    records: list[str] = field(default_factory=list)
    rrset: Any = None
    rcode: str | None = None
    error: str | None = None
    elapsed_ms: float = 0.0

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    def as_text_records(self) -> list[str]:
        return self.records


# ---------------- Cache ----------------

class _Cache:
    def __init__(self, ttl: float):
        self.ttl = ttl
        self._lock = threading.Lock()
        self._store: dict[tuple, tuple[float, DnsResult]] = {}

    def get(self, key: tuple) -> DnsResult | None:
        with self._lock:
            entry = self._store.get(key)
            if not entry:
                return None
            ts, val = entry
            if time.time() - ts > self.ttl:
                self._store.pop(key, None)
                return None
            return val

    def put(self, key: tuple, val: DnsResult) -> None:
        with self._lock:
            self._store[key] = (time.time(), val)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()


_CACHE = _Cache(DNS_CACHE_TTL)


def clear_dns_cache() -> None:
    _CACHE.clear()


# ---------------- Resolver factory ----------------

def make_resolver(nameservers: list[str] | None = None) -> dns.resolver.Resolver:
    r = dns.resolver.Resolver(configure=True)
    r.timeout = DNS_TIMEOUT
    r.lifetime = DNS_LIFETIME
    if nameservers:
        r.nameservers = list(nameservers)
    try:
        r.use_edns(0, dns.flags.DO if hasattr(dns.flags, "DO") else 0x8000,
                   payload=DNS_UDP_PAYLOAD)
    except Exception:  # noqa: BLE001
        pass
    return r


# ---------------- Core query ----------------

def _resolver_id(resolver: dns.resolver.Resolver) -> tuple:
    return tuple(resolver.nameservers or ())


def query_ex(
    host: str,
    rtype: str,
    resolver: dns.resolver.Resolver | None = None,
    want_dnssec: bool = False,
    use_cache: bool = True,
) -> DnsResult:
    """Status-aware DNS query with cache, retries, budget and UDP→TCP fallback."""
    resolver = resolver or make_resolver()
    key = (host.lower(), rtype.upper(), _resolver_id(resolver), want_dnssec)
    if use_cache:
        hit = _CACHE.get(key)
        if hit is not None:
            return hit

    start = time.time()
    result = _do_query(host, rtype, resolver, want_dnssec)
    result.elapsed_ms = round((time.time() - start) * 1000.0, 1)
    if use_cache and result.status in ("ok", "empty", "nxdomain"):
        _CACHE.put(key, result)
    return result


def _do_query(
    host: str,
    rtype: str,
    resolver: dns.resolver.Resolver,
    want_dnssec: bool,
) -> DnsResult:
    rtype_u = rtype.upper()
    last_err = None
    for attempt in range(DNS_RETRIES + 1):
        try:
            _BUDGET.charge(1)
        except DnsBudgetExceeded as exc:
            return DnsResult(host, rtype_u, "budget", error=str(exc))
        try:
            answer = resolver.resolve(
                host, rtype_u,
                raise_on_no_answer=False,
                lifetime=DNS_LIFETIME,
            )
            rcode = dns.rcode.to_text(answer.response.rcode()) if answer.response else None
            if answer.rrset is None:
                return DnsResult(host, rtype_u, "empty", rcode=rcode)
            return DnsResult(
                host, rtype_u, "ok",
                records=[r.to_text() for r in answer],
                rrset=answer.rrset,
                rcode=rcode or "NOERROR",
            )
        except dns.resolver.NXDOMAIN:
            return DnsResult(host, rtype_u, "nxdomain", rcode="NXDOMAIN")
        except dns.resolver.NoAnswer:
            return DnsResult(host, rtype_u, "empty", rcode="NOERROR")
        except dns.resolver.NoNameservers as exc:
            last_err = str(exc)
            return DnsResult(host, rtype_u, "servfail", error=last_err,
                             rcode="SERVFAIL")
        except dns.resolver.LifetimeTimeout as exc:
            last_err = str(exc)
            # retry
        except dns.exception.Timeout as exc:
            last_err = str(exc)
            # retry
        except dns.exception.DNSException as exc:
            last_err = str(exc)
            return DnsResult(host, rtype_u, "error", error=last_err)
        except Exception as exc:  # noqa: BLE001
            last_err = f"{type(exc).__name__}: {exc}"
            log.debug("DNS query error %s %s: %s", host, rtype_u, last_err)
            return DnsResult(host, rtype_u, "error", error=last_err)
    return DnsResult(host, rtype_u, "timeout", error=last_err or "timeout")


def query(
    host: str,
    rtype: str,
    resolver: dns.resolver.Resolver | None = None,
) -> list[str]:
    """Backward-compatible list-of-strings wrapper. Empty on any failure.

    New code should prefer query_ex() and inspect .status.
    """
    res = query_ex(host, rtype, resolver)
    return res.records if res.ok else []


def get_raw_rrset(host: str, rtype: str, resolver: dns.resolver.Resolver | None = None):
    res = query_ex(host, rtype, resolver)
    return res.rrset


# ---------------- Utilities ----------------

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def extract_txt_strings(raw_records: list[str]) -> list[str]:
    """Join multi-chunk quoted strings in TXT rdata into one logical string."""
    import re as _re
    out = []
    for raw in raw_records:
        joined = "".join(_re.findall(r'"([^"]*)"', raw))
        if not joined:
            joined = raw.strip('"')
        out.append(joined)
    return out