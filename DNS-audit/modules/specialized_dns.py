"""Specialized and legacy DNS record enumeration."""

from config import (
    ENUM_SERVICE_RECORDS, ENUM_MISC_RECORDS,
    ENUM_DNSSEC_RECORDS, ENUM_AUTH_RECORDS,
)
from modules.dns_records import _record_entry  # parser-aware entry helper
from utils.helpers import make_resolver, query_ex
from utils.logger import get_logger

log = get_logger("specialized_dns")

# Public constant preserved for backwards compatibility
SPECIAL_RECORDS = list(dict.fromkeys(
    ENUM_SERVICE_RECORDS + ENUM_DNSSEC_RECORDS
    + ENUM_AUTH_RECORDS + ENUM_MISC_RECORDS
))

SRV_SERVICES = [
    "_sip._tcp", "_sip._tls", "_sip._udp",
    "_xmpp-server._tcp", "_xmpp-client._tcp",
    "_imap._tcp", "_imaps._tcp",
    "_submission._tcp", "_submissions._tcp",
    "_autodiscover._tcp", "_autoconfig._tcp",
    "_ldap._tcp", "_ldaps._tcp",
    "_kerberos._tcp", "_kpasswd._tcp",
    "_smtp._tcp", "_pop3._tcp", "_pop3s._tcp",
    "_caldavs._tcp", "_carddavs._tcp",
    "_matrix._tcp", "_minecraft._tcp", "_stun._tcp", "_turn._udp",
]


def assess(domain: str, resolver=None) -> dict:
    """Enumerate specialized records at the apex + common SRV services."""
    resolver = resolver or make_resolver()
    out = {
        "domain": domain,
        "records": {},
        "record_status": {},
        "srv_services": {},
        "supported": [],
        "unsupported_or_missing": [],
    }

    seen = set()
    for rtype in SPECIAL_RECORDS:
        if rtype in seen or rtype == "SRV":
            continue
        seen.add(rtype)
        try:
            res = query_ex(domain, rtype, resolver)
        except Exception as exc:  # noqa: BLE001
            out["records"][rtype] = []
            out["record_status"][rtype] = {
                "status": "error",
                "rcode": None,
                "error": str(exc),
                "parsed": [],
            }
            out["unsupported_or_missing"].append(f"{rtype} (error)")
            continue
        out["records"][rtype] = res.records if res.ok else []
        entry = _record_entry(res)
        out["record_status"][rtype] = {
            "status": entry["status"],
            "rcode": entry["rcode"],
            "error": entry["error"],
            "parsed": entry["parsed"],
        }
        if res.ok:
            out["supported"].append(rtype)
        else:
            out["unsupported_or_missing"].append(f"{rtype} ({res.status})")

    for svc in SRV_SERVICES:
        try:
            res = query_ex(f"{svc}.{domain}", "SRV", resolver)
        except Exception as exc:  # noqa: BLE001
            log.debug("SRV probe %s failed: %s", svc, exc)
            continue
        if res.ok:
            entry = _record_entry(res)
            out["srv_services"][svc] = {
                "records": res.records,
                "parsed": entry["parsed"],
                "ttl": entry["ttl"],
            }

    out["srv_summary"] = {
        "services_found": list(out["srv_services"].keys()),
        "note": "Probed common service prefixes only; not exhaustive.",
    }
    return out