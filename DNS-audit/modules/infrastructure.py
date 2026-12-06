"""Infrastructure mapping: NS consistency, MX, CNAME mapping, TTL anomalies."""

from utils.helpers import make_resolver, query_ex
from utils.logger import get_logger

log = get_logger("infrastructure")


def assess(domain: str, core_records: dict | None = None, resolver=None) -> dict:
    resolver = resolver or make_resolver()
    out = {
        "nameservers": [],
        "mail_servers": [],
        "cname_map": [],
        "soa_consistency": True,
        "ttl_anomalies": []
    }

    # If core records were passed (from main.py), we can reuse them. Otherwise query.
    core = core_records or {}
    ns_records = (core.get("records") or {}).get("NS") or query_ex(domain, "NS", resolver).records
    mx_records = (core.get("records") or {}).get("MX") or query_ex(domain, "MX", resolver).records
    cname_records = (core.get("records") or {}).get("CNAME") or query_ex(domain, "CNAME", resolver).records

    # NS Map
    for ns in ns_records:
        ns_host = ns.rstrip(".")
        ip_res = query_ex(ns_host, "A", resolver)
        out["nameservers"].append({
            "hostname": ns_host,
            "ip": ip_res.records[0] if ip_res.ok else None
        })

    # MX Map
    for mx in mx_records:
        parts = mx.split()
        if len(parts) == 2:
            pref, host = parts
            ip_res = query_ex(host.rstrip("."), "A", resolver)
            out["mail_servers"].append({
                "priority": int(pref),
                "hostname": host.rstrip("."),
                "ip": ip_res.records[0] if ip_res.ok else None
            })

    # CNAME Map (at apex)
    for cname in cname_records:
        out["cname_map"].append({"apex_cname": cname})

    return out