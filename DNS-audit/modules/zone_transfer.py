"""Safe AXFR (Zone Transfer) testing with per-NS evidence.

Top-level statuses:
  - no_ns        : could not resolve NS records
  - vulnerable   : at least one NS allowed AXFR
  - secure       : every NS explicitly refused AXFR (no timeouts, no errors)
  - inconclusive : at least one NS timed out or errored, none vulnerable
"""

import time

import dns.exception
import dns.query
import dns.rdatatype
import dns.zone

from config import AXFR_MAX_RECORDS, AXFR_MAX_BYTES, AXFR_TIMEOUT
from utils.helpers import make_resolver, query_ex
from utils.logger import get_logger

log = get_logger("zone_transfer")


def _read_axfr_with_limits(ip: str, domain: str) -> tuple[list[str], bool]:
    """Perform AXFR and abort mid-stream once record or byte limits are hit.

    Returns (records, limit_hit).
    """
    records = []
    total_bytes = 0
    limit_hit = False

    try:
        xfr = dns.query.xfr(ip, domain, timeout=AXFR_TIMEOUT, relativize=False)
        for message in xfr:
            for rrset in message.answer:
                for rdata in rrset:
                    line = (
                        f"{rrset.name} {rrset.ttl} "
                        f"{dns.rdatatype.to_text(rrset.rdtype)} {rdata}"
                    )
                    records.append(line)
                    total_bytes += len(line.encode("utf-8"))
                    if len(records) >= AXFR_MAX_RECORDS \
                            or total_bytes >= AXFR_MAX_BYTES:
                        limit_hit = True
                        return records, limit_hit
    except (dns.exception.FormError, dns.query.TransferError):
        raise
    except dns.exception.Timeout:
        raise
    return records, limit_hit


def test_axfr(domain: str, resolver=None) -> dict:
    resolver = resolver or make_resolver()

    ns_res = query_ex(domain, "NS", resolver)
    if not ns_res.ok or not ns_res.records:
        return {
            "status": "no_ns",
            "message": "Could not resolve NS records; AXFR untestable.",
            "transfers": [],
        }

    nameservers = [ns.rstrip(".") for ns in ns_res.records]
    transfers = []
    stats = {"success": 0, "refused": 0, "timeout": 0, "error": 0, "no_a": 0}

    for ns in nameservers:
        ip_res = query_ex(ns, "A", resolver)
        if not ip_res.ok or not ip_res.records:
            transfers.append({
                "nameserver": ns, "ip": None, "status": "no_a_record",
                "reason": "Could not resolve A record for NS",
            })
            stats["no_a"] += 1
            continue
        ip = ip_res.records[0]

        try:
            start = time.time()
            records, limit_hit = _read_axfr_with_limits(ip, domain)
            transfers.append({
                "nameserver": ns, "ip": ip, "status": "success",
                "records_transferred": len(records),
                "limit_reached": limit_hit,
                "sample": records[:20],
                "elapsed_ms": round((time.time() - start) * 1000, 1),
            })
            stats["success"] += 1
        except (dns.exception.FormError, dns.query.TransferError):
            transfers.append({"nameserver": ns, "ip": ip, "status": "refused"})
            stats["refused"] += 1
        except dns.exception.Timeout:
            transfers.append({"nameserver": ns, "ip": ip, "status": "timeout"})
            stats["timeout"] += 1
        except Exception as exc:
            transfers.append({
                "nameserver": ns, "ip": ip, "status": "error",
                "error": str(exc),
            })
            stats["error"] += 1

    # Classify (be conservative):
    if stats["success"] > 0:
        status = "vulnerable"
        message = "At least one NS allowed a full or partial zone transfer."
    elif stats["refused"] > 0 and stats["timeout"] == 0 and stats["error"] == 0:
        # Only consider "secure" when every NS explicitly refused
        if stats["refused"] == (stats["refused"] + stats["no_a"]):
            status = "secure"
            message = "Every responding NS refused AXFR; no timeouts."
        else:
            status = "inconclusive"
            message = ("Some NS refused, but some had no resolvable A record. "
                       "Cannot fully confirm security.")
    elif stats["timeout"] > 0 or stats["error"] > 0:
        status = "inconclusive"
        message = ("At least one NS timed out or errored; cannot conclude "
                   "that all NS are secure.")
    else:
        status = "inconclusive"
        message = "Insufficient responses to determine AXFR policy."

    return {
        "status": status,
        "message": message,
        "stats": stats,
        "transfers": transfers,
    }