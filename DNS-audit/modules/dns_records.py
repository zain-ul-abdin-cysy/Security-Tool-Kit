"""Core + extended DNS record enumeration with per-record status and TTL."""

import dns.exception
import dns.reversename
import dns.rdatatype

from config import (
    CNAME_MAX_DEPTH, ENUM_CORE_RECORDS, ENUM_ALL_RECORDS,
    ENUM_MAX_RTYPE_QUERIES,
)
from utils.helpers import make_resolver, query_ex
from utils.logger import get_logger

log = get_logger("dns_records")

# Backwards-compatible public constant
CORE_RECORDS = list(ENUM_CORE_RECORDS)

# Per-type parser registry: {rtype: fn(rdata) -> dict}
# Every parser returns a JSON-safe dict and never raises upward.
_PARSERS = {}


def _parser(rtype: str):
    def deco(fn):
        _PARSERS[rtype] = fn
        return fn
    return deco


@_parser("MX")
def _parse_mx(rdata):
    return {
        "preference": int(rdata.preference),
        "exchange": str(rdata.exchange).rstrip("."),
    }


@_parser("SRV")
def _parse_srv(rdata):
    return {
        "priority": int(rdata.priority),
        "weight": int(rdata.weight),
        "port": int(rdata.port),
        "target": str(rdata.target).rstrip("."),
    }


@_parser("NAPTR")
def _parse_naptr(rdata):
    return {
        "order": int(rdata.order),
        "preference": int(rdata.preference),
        "flags": rdata.flags,
        "service": rdata.service,
        "regexp": rdata.regexp,
        "replacement": str(rdata.replacement).rstrip("."),
    }


@_parser("SSHFP")
def _parse_sshfp(rdata):
    return {
        "algorithm": int(rdata.algorithm),
        "fp_type": int(rdata.fp_type),
        "fingerprint": rdata.fingerprint.hex(),
    }


@_parser("TLSA")
def _parse_tlsa(rdata):
    return {
        "usage": int(rdata.usage),
        "selector": int(rdata.selector),
        "matching_type": int(rdata.matching_type),
        "cert": rdata.cert.hex(),
    }


@_parser("CAA")
def _parse_caa(rdata):
    tag = rdata.tag.decode("ascii", "replace") if isinstance(rdata.tag, bytes) else str(rdata.tag)
    value = rdata.value.decode("utf-8", "replace") if isinstance(rdata.value, bytes) else str(rdata.value)
    return {
        "flags": int(rdata.flags),
        "tag": tag,
        "value": value,
    }


@_parser("SVCB")
def _parse_svcb(rdata):
    return {
        "priority": int(rdata.priority),
        "target": str(rdata.target).rstrip("."),
        "params": [p.to_text() for p in getattr(rdata, "params", [])],
    }


# HTTPS shares structure with SVCB
_PARSERS["HTTPS"] = _PARSERS["SVCB"]


@_parser("LOC")
def _parse_loc(rdata):
    return {"text": rdata.to_text()}


@_parser("HINFO")
def _parse_hinfo(rdata):
    return {"cpu": rdata.cpu, "os": rdata.os}


@_parser("RP")
def _parse_rp(rdata):
    return {
        "mbox": str(rdata.mbox).rstrip("."),
        "txt": str(rdata.txt).rstrip("."),
    }


@_parser("ZONEMD")
def _parse_zonemd(rdata):
    digest = rdata.digest.hex() if hasattr(rdata.digest, "hex") else str(rdata.digest)
    return {
        "serial": int(rdata.serial),
        "scheme": int(rdata.scheme),
        "hash_algorithm": int(rdata.hash_algorithm),
        "digest": digest,
    }


def _record_entry(result) -> dict:
    """Build a JSON-safe entry from a DnsResult."""
    ttl = None
    if result.rrset is not None:
        try:
            ttl = result.rrset.ttl
        except Exception:  # noqa: BLE001
            ttl = None
    parsed = []
    if result.rrset is not None:
        parser = _PARSERS.get(result.rtype.upper())
        if parser:
            for rdata in result.rrset:
                try:
                    parsed.append(parser(rdata))
                except Exception as exc:  # noqa: BLE001
                    parsed.append({"parse_error": str(exc)})
    return {
        "values": list(result.records),
        "parsed": parsed,
        "ttl": ttl,
        "status": result.status,
        "rcode": result.rcode,
        "error": result.error,
        "elapsed_ms": result.elapsed_ms,
    }


def _reverse_lookup(addr: str, resolver) -> dict:
    """Best-effort PTR for one address. Never raises."""
    try:
        rev = dns.reversename.from_address(addr).to_text()
        res = query_ex(rev, "PTR", resolver)
        return _record_entry(res)
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "error": str(exc)}


def enumerate_core(domain: str, resolver=None) -> dict:
    """Enumerate all supported record types at the apex.

    Preserves Phase 1 interface and keys:
      - domain, records, errors, statuses, soa_summary
    Adds new keys (additive):
      - records["PTR_A"], records["PTR_AAAA"]
      - statuses entries now contain a "parsed" list
    Every status entry is guaranteed to contain:
      values, parsed, ttl, status, rcode, error, elapsed_ms
    """
    resolver = resolver or make_resolver()
    out = {"domain": domain, "records": {}, "errors": [], "statuses": {}}

    seen_types: set[str] = set()
    for rtype in ENUM_ALL_RECORDS:
        if rtype in seen_types:
            continue
        seen_types.add(rtype)
        if len(seen_types) > ENUM_MAX_RTYPE_QUERIES:
            out["errors"].append(
                f"Record-type query cap ({ENUM_MAX_RTYPE_QUERIES}) exceeded; "
                "remaining types skipped."
            )
            break
        try:
            res = query_ex(domain, rtype, resolver)
        except Exception as exc:  # noqa: BLE001
            out["records"][rtype] = []
            out["statuses"][rtype] = {
                "values": [],
                "parsed": [],
                "ttl": None,
                "status": "error",
                "rcode": None,
                "error": str(exc),
                "elapsed_ms": 0.0,
            }
            out["errors"].append(f"{rtype}: {exc}")
            continue
        out["records"][rtype] = res.records if res.ok else []
        out["statuses"][rtype] = _record_entry(res)
        if res.error and res.status in ("error", "servfail", "timeout", "budget"):
            out["errors"].append(f"{rtype}: {res.status} — {res.error}")

    # Helper to ensure all status dictionaries have the same keys
    def _uniform_status(status_dict: dict, values: list) -> dict:
        return {
            "values": list(values),
            "parsed": status_dict.get("parsed", []),
            "ttl": status_dict.get("ttl"),
            "status": status_dict.get("status", "unknown"),
            "rcode": status_dict.get("rcode"),
            "error": status_dict.get("error"),
            "elapsed_ms": status_dict.get("elapsed_ms", 0.0),
        }

    # PTR of first A and first AAAA (additive; original PTR retained)
    for v6, label in ((False, "PTR_A"), (True, "PTR_AAAA")):
        rtype = "AAAA" if v6 else "A"
        firsts = out["records"].get(rtype) or []
        if firsts:
            ptr = _reverse_lookup(firsts[0], resolver)
            values = ptr.get("values", [])
            out["records"][label] = values
            out["statuses"][label] = _uniform_status(ptr, values)
        else:
            out["records"][label] = []
            out["statuses"][label] = _uniform_status(
                {"status": "skipped"}, []
            )

    # Backwards-compatible single PTR key = PTR of first A (if any)
    out["records"]["PTR"] = out["records"].get("PTR_A", [])
    out["statuses"]["PTR"] = _uniform_status(
        out["statuses"].get("PTR_A", {"status": "skipped"}),
        out["records"].get("PTR_A", []),
    )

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


def detect_dangling_cname(domain: str, resolver=None,
                          max_depth: int | None = None) -> dict:
    """Detect dangling CNAMEs without false positives.

    Statuses: no_cname | valid | dangling | inconclusive.
    Preserves Phase 1 result structure.
    """
    resolver = resolver or make_resolver()
    depth_limit = max_depth or CNAME_MAX_DEPTH

    out = {
        "chain": [],
        "dangling": False,
        "final_status": None,
        "final_target": None,
        "status": "inconclusive",
        "reason": "",
    }
    seen: set[str] = set()
    current = domain
    had_cname = False

    for _ in range(depth_limit):
        if current in seen:
            out.update(
                status="inconclusive",
                final_status="loop",
                final_target=current,
                reason=f"CNAME loop detected at {current}.",
            )
            return out
        seen.add(current)
        res = query_ex(current, "CNAME", resolver)

        if res.status == "nxdomain":
            if had_cname:
                out.update(
                    dangling=True,
                    status="dangling",
                    reason=f"Final CNAME target {current!r} is NXDOMAIN.",
                )
            else:
                out.update(
                    status="no_cname",
                    reason="Apex itself is NXDOMAIN; no CNAME to follow.",
                )
            out.update(final_target=current, final_status="nxdomain")
            return out

        if res.status in ("servfail", "refused", "timeout", "error", "budget"):
            out.update(
                status="inconclusive",
                final_status=res.status,
                final_target=current,
                reason=f"CNAME query for {current!r} failed: {res.status}.",
            )
            return out

        if res.status == "empty" or not res.ok:
            if not had_cname:
                out.update(
                    status="no_cname",
                    final_status=res.status,
                    reason="No CNAME record at apex.",
                )
                return out
            out["final_target"] = current
            break

        had_cname = True
        target = res.records[0].rstrip(".")
        out["chain"].append({"from": current, "to": target})
        current = target
    else:
        out.update(
            status="inconclusive",
            final_status="depth_exceeded",
            final_target=current,
            reason=f"CNAME chain exceeded max depth ({depth_limit}).",
        )
        return out

    # Verify final target resolves (A or AAAA)
    final = out["final_target"] or current
    a = query_ex(final, "A", resolver)
    aaaa = query_ex(final, "AAAA", resolver)

    a_ok, aaaa_ok = a.ok, aaaa.ok
    conclusive_failure = (
        (a.status == "nxdomain" or aaaa.status == "nxdomain")
        and not a_ok and not aaaa_ok
    )
    inconclusive = any(
        r.status in ("servfail", "refused", "timeout", "error", "budget")
        for r in (a, aaaa)
    )

    if a_ok or aaaa_ok:
        out.update(
            status="valid",
            final_status="ok",
            reason="Final CNAME target resolves.",
        )
    elif conclusive_failure:
        out.update(
            dangling=True,
            status="dangling",
            final_status="nxdomain",
            reason=f"Final CNAME target {final!r} is NXDOMAIN (A/AAAA).",
        )
    elif inconclusive:
        out.update(
            status="inconclusive",
            final_status=a.status if a.status != "empty" else aaaa.status,
            reason="Final CNAME target resolution was inconclusive.",
        )
    else:
        out.update(
            status="inconclusive",
            final_status="nodata",
            reason=(
                f"Final CNAME target {final!r} exists but has no A/AAAA "
                "records; manual review required."
            ),
        )
    return out


def query_numeric(domain: str, rtype_number: int, resolver=None) -> dict:
    """Query an IANA numeric rtype via dnspython's TYPE#### syntax.

    Helper primarily used by tests and advanced scans.
    """
    resolver = resolver or make_resolver()
    rtype_str = f"TYPE{rtype_number}"
    res = query_ex(domain, rtype_str, resolver)
    return _record_entry(res)