"""Core DNS record enumeration."""

from utils.helpers import query, make_resolver
from utils.logger import get_logger

log = get_logger("dns_records")

CORE_RECORDS = ["A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT", "CAA"]


def enumerate_core(domain: str) -> dict:
    resolver = make_resolver()
    result = {"domain": domain, "records": {}, "errors": []}

    for rtype in CORE_RECORDS:
        try:
            result["records"][rtype] = query(domain, rtype, resolver)
        except Exception as exc:  # noqa: BLE001
            result["errors"].append(f"{rtype}: {exc}")
            result["records"][rtype] = []

    # PTR — reverse lookup of the first A record
    a_records = result["records"].get("A") or []
    ptr_records = []
    if a_records:
        from dns.reversename import from_address
        try:
            rev = from_address(a_records[0]).to_text()
            ptr_records = query(rev, "PTR", resolver)
        except Exception as exc:  # noqa: BLE001
            result["errors"].append(f"PTR: {exc}")
    result["records"]["PTR"] = ptr_records

    # SOA summary
    soa = result["records"].get("SOA") or []
    result["soa_summary"] = _parse_soa(soa[0]) if soa else None
    return result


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


def check_ns_consistency(domain: str, ns_records: list[str]) -> dict:
    """Ensure NS hostnames resolve to an IP (basic consistency)."""
    resolver = make_resolver()
    resolved, unresolved = [], []
    for ns in ns_records[:10]:
        ns_host = ns.rstrip(".")
        ips = query(ns_host, "A", resolver) + query(ns_host, "AAAA", resolver)
        (resolved if ips else unresolved).append(ns_host)
    return {"resolved": resolved, "unresolved": unresolved}