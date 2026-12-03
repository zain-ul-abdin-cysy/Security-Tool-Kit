"""Specialized and legacy DNS record enumeration."""

from utils.helpers import query, make_resolver
from utils.logger import get_logger

log = get_logger("specialized_dns")

SPECIAL_RECORDS = [
    "SRV", "NAPTR", "SSHFP", "TLSA", "LOC", "HINFO", "DNAME", "RP", "CERT",
    "SVCB", "HTTPS",
]

SRV_SERVICES = [
    "_sip._tcp", "_sip._udp", "_xmpp-server._tcp", "_xmpp-client._tcp",
    "_imap._tcp", "_submission._tcp", "_autodiscover._tcp",
    "_ldap._tcp", "_kerberos._tcp", "_smtp._tcp",
]


def assess(domain: str) -> dict:
    resolver = make_resolver()
    out = {"domain": domain, "records": {}, "srv_services": {},
           "supported": [], "unsupported_or_missing": []}

    for rtype in SPECIAL_RECORDS:
        if rtype == "SRV":
            continue
        records = query(domain, rtype, resolver)
        out["records"][rtype] = records
        (out["supported"] if records else out["unsupported_or_missing"]).append(rtype)

    for svc in SRV_SERVICES:
        recs = query(f"{svc}.{domain}", "SRV", resolver)
        if recs:
            out["srv_services"][svc] = recs

    out["srv_summary"] = {
        "services_found": list(out["srv_services"].keys()),
        "note": "Probed common service prefixes only; not exhaustive.",
    }
    return out