"""Specialized and legacy DNS record enumeration."""

from utils.helpers import make_resolver, query_ex
from utils.logger import get_logger

log = get_logger("specialized_dns")

SPECIAL_RECORDS = [
    "SRV", "NAPTR", "SSHFP", "TLSA", "LOC", "HINFO", "DNAME", "RP",
    "CERT", "SVCB", "HTTPS",
]

SRV_SERVICES = [
    "_sip._tcp", "_sip._udp", "_xmpp-server._tcp", "_xmpp-client._tcp",
    "_imap._tcp", "_submission._tcp", "_autodiscover._tcp",
    "_ldap._tcp", "_kerberos._tcp", "_smtp._tcp",
]


def assess(domain: str, resolver=None) -> dict:
    resolver = resolver or make_resolver()
    out = {
        "domain": domain,
        "records": {},
        "record_status": {},
        "srv_services": {},
        "supported": [],
        "unsupported_or_missing": [],
    }
    for rtype in SPECIAL_RECORDS:
        if rtype == "SRV":
            continue
        res = query_ex(domain, rtype, resolver)
        out["records"][rtype] = res.records if res.ok else []
        out["record_status"][rtype] = {
            "status": res.status, "rcode": res.rcode, "error": res.error,
        }
        if res.ok:
            out["supported"].append(rtype)
        else:
            out["unsupported_or_missing"].append(
                f"{rtype} ({res.status})"
            )

    for svc in SRV_SERVICES:
        res = query_ex(f"{svc}.{domain}", "SRV", resolver)
        if res.ok:
            out["srv_services"][svc] = res.records

    out["srv_summary"] = {
        "services_found": list(out["srv_services"].keys()),
        "note": "Probed common service prefixes only; not exhaustive.",
    }
    return out