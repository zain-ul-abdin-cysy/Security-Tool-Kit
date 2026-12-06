"""Subdomain enumeration with wildcard detection and budget enforcement."""

import os
from concurrent.futures import ThreadPoolExecutor, as_completed

from config import (
    SUBDOMAIN_MAX_QUERIES, SUBDOMAIN_WORKERS, SUBDOMAIN_WILDCARD_PROBES,
    DEFAULT_SUBDOMAIN_WORDLIST, SUBDOMAIN_WORDLIST_PATH,
)
from utils.helpers import make_resolver, query_ex, now_iso
from utils.logger import get_logger

log = get_logger("subdomain_enum")


def _load_wordlist(path: str | None) -> list[str]:
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fh:
            return [
                line.strip() for line in fh
                if line.strip() and not line.startswith("#")
            ]
    return DEFAULT_SUBDOMAIN_WORDLIST


def _probe_wildcard(domain: str, resolver) -> dict:
    import secrets
    hits = []
    queries_used = 0
    for _ in range(SUBDOMAIN_WILDCARD_PROBES):
        probe = f"nx-{secrets.token_hex(4)}.{domain}"
        res = query_ex(probe, "A", resolver)
        queries_used += 1
        if res.ok and res.records:
            hits.append(res.records)
    if not hits:
        return {"active": False, "answer": [], "queries_used": queries_used}
    return {
        "active": len(hits) >= max(1, SUBDOMAIN_WILDCARD_PROBES - 1),
        "answer": hits[0],
        "queries_used": queries_used,
    }


def _resolve_subdomain(sub: str, domain: str, resolver,
                       wildcard_answers: list[str]) -> dict:
    fqdn = f"{sub}.{domain}"
    a_res = query_ex(fqdn, "A", resolver)
    aaaa_res = query_ex(fqdn, "AAAA", resolver)
    cname_res = query_ex(fqdn, "CNAME", resolver)
    queries_used = 3

    ips = []
    if a_res.ok:
        ips.extend(a_res.records)
    if aaaa_res.ok:
        ips.extend(aaaa_res.records)
    cname = (
        cname_res.records[0].rstrip(".")
        if cname_res.ok and cname_res.records else None
    )

    if cname and not ips:
        target_a = query_ex(cname, "A", resolver)
        queries_used += 1
        if target_a.ok:
            ips.extend(target_a.records)

    is_wildcard_candidate = bool(
        wildcard_answers and ips and set(ips).issubset(set(wildcard_answers))
    )

    return {
        "subdomain": fqdn,
        "resolved_ips": ips,
        "cname_target": cname,
        "status": "found" if (ips or cname) else "empty",
        "is_wildcard_candidate": is_wildcard_candidate,
        "timestamp": now_iso(),
        "queries_used": queries_used,
    }


def enumerate_subdomains(domain: str, wordlist_path: str | None = None,
                         max_queries: int | None = None, resolver=None) -> dict:
    resolver = resolver or make_resolver()
    limit = max_queries or SUBDOMAIN_MAX_QUERIES
    words = _load_wordlist(wordlist_path or SUBDOMAIN_WORDLIST_PATH)
    if len(words) > limit:
        words = words[:limit]

    wildcard = _probe_wildcard(domain, resolver)
    total_queries = wildcard["queries_used"]

    # Budget remaining after wildcard probes
    remaining_budget = max(0, limit - total_queries)
    # Each subdomain costs at least 3 queries (A, AAAA, CNAME)
    max_schedulable = remaining_budget // 3
    scheduled = words[:max_schedulable]
    skipped = len(words) - len(scheduled)

    results = []
    for word in scheduled:
        try:
            res = _resolve_subdomain(word, domain, resolver, wildcard["answer"])
            total_queries += res["queries_used"]
            if res["status"] == "found":
                results.append(res)
        except Exception as exc:
            log.debug("Subdomain resolution failed for %s: %s", word, exc)

    confirmed = [r for r in results if not r["is_wildcard_candidate"]]
    wildcard_candidates = [r for r in results if r["is_wildcard_candidate"]]

    return {
        "wildcard_detected": wildcard["active"],
        "wildcard_answer": wildcard["answer"],
        "queries_made": total_queries,
        "queries_budget": limit,
        "wordlist_size": len(words),
        "scheduled": len(scheduled),
        "skipped_due_to_budget": skipped,
        "subdomains": results,
        "confirmed": confirmed,
        "wildcard_candidates": wildcard_candidates,
        "confirmed_count": len(confirmed),
        "wildcard_candidate_count": len(wildcard_candidates),
        "note": (
            "Wildcard DNS is active — entries in wildcard_candidates are NOT "
            "confirmed and should not be treated as real subdomains."
            if wildcard["active"] else "Enumeration complete."
        ),
    }