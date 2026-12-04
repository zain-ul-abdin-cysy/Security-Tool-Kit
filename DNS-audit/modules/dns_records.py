"""Core DNS record enumeration with per-record status, TTL, and rcode."""

import dns.reversename

from utils.helpers import make_resolver, query_ex
from utils.logger import get_logger

log = get_logger("dns_records")

CORE_RECORDS = ["A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT", "CAA"]


def _record_entry(result) -> dict:
    ttl = None
    if result.rrset is not None:
        try:
            ttl = result.rrset.ttl
        except Exception:  # noqa: BLE001
            ttl = None
    return {
        "values": list(result.records),
        "ttl": ttl,
        "status": result.status,
        "rcode": result.rcode,
        "error": result.error,
        "elapsed_ms": result.elapsed_ms,
    }


def enumerate_core(domain: str, resolver=None) -> dict:
    resolver = resolver or make_resolver()
    out = {"domain": domain, "records": {}, "errors": [], "statuses": {}}
    for rtype in CORE_RECORDS:
        res = query_ex(domain, rtype, resolver)
        out["records"][rtype] = res.records if res.ok else []
        out["statuses"][rtype] = _record_entry(res)
        if res.error and res.status in ("error", "servfail", "timeout", "budget"):
            out["errors"].append(f"{rtype}: {res.status} — {res.error}")

    # PTR of first A
    a_records = out["records"].get("A") or []
    ptr_values, ptr_meta = [], {"status": "skipped"}
    if a_records:
        try:
            rev = dns.reversename.from_address(a_records[0]).to_text()
            res = query_ex(rev, "PTR", resolver)
            ptr_values = res.records if res.ok else []
            ptr_meta = _record_entry(res)
            if res.error and res.status in ("error", "servfail", "timeout"):
                out["errors"].append(f"PTR: {res.status} — {res.error}")
        except Exception as exc:  # noqa: BLE001
            ptr_meta = {"status": "error", "error": str(exc)}
            out["errors"].append(f"PTR: {exc}")
    out["records"]["PTR"] = ptr_values
    out["statuses"]["PTR"] = ptr_meta

    soa = out["records"].get("SOA") or []
    out["soa_summary"] = _parse_soa(soa[0]) if soa else None
    return out


def _parse_soa(text: str) -> dict:
    parts = text.split()
    if len(parts) < 7:
        return {"raw": text}
    return {
        "raw": text,
        "primary_ns": parts[0],
        "admin_email": parts[1].replace(".", "@", 1),
        "serial": parts[2],
        "refresh": parts[3],
        "retry": parts[4],
        "expire": parts[5],
        "minimum_ttl": parts[6],
    }


def check_ns_consistency(domain: str, ns_records: list[str], resolver=None) -> dict:
    resolver = resolver or make_resolver()
    resolved, unresolved = [], []
    for ns in ns_records[:10]:
        ns_host = ns.rstrip(".")
        ips = query_ex(ns_host, "A", resolver).records
        if not ips:
            ips = query_ex(ns_host, "AAAA", resolver).records
        (resolved if ips else unresolved).append(ns_host)
    return {"resolved": resolved, "unresolved": unresolved}


def detect_dangling_cname(domain: str, resolver=None) -> dict:
    """Detect CNAME chains whose final target does not resolve (dangling)."""
    resolver = resolver or make_resolver()
    out = {"chain": [], "dangling": False, "final_status": None, "final_target": None}
    seen = set()
    current = domain
    for _ in range(10):
        if current in seen:
            break
        seen.add(current)
        res = query_ex(current, "CNAME", resolver)
        if not res.ok:
            out["final_status"] = res.status
            break
        nxt = res.records[0].rstrip(".") if res.records else None
        if not nxt:
            out["final_status"] = res.status
            break
        out["chain"].append({"from": current, "to": nxt})
        a = query_ex(nxt, "A", resolver)
        if a.ok:
            out["final_target"] = nxt
            out["final_status"] = "ok"
            return out
        current = nxt
    out["final_target"] = current
    if out["final_status"] in ("nxdomain", "empty"):
        out["dangling"] = True
    return out