"""DNSSEC assessment (DNSKEY/DS/RRSIG/NSEC/NSEC3)."""

from datetime import datetime, timezone

from utils.helpers import query, get_raw_rrset, make_resolver
from utils.logger import get_logger

log = get_logger("dnssec")


def _alg_name(alg: int) -> str:
    return {
        5: "RSASHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256",
        10: "RSASHA512", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384",
        15: "ED25519", 16: "ED448",
    }.get(alg, f"Unknown({alg})")


def assess(domain: str) -> dict:
    resolver = make_resolver()
    result = {
        "domain": domain,
        "dnskey": [], "ds": [], "rrsig_present": False,
        "nsec": False, "nsec3": False,
        "validated": "unknown",
        "signature_issues": [],
        "notes": [],
    }

    dnskey_rrset = get_raw_rrset(domain, "DNSKEY", resolver)
    if dnskey_rrset:
        for rdata in dnskey_rrset:
            result["dnskey"].append({
                "flags": rdata.flags,
                "algorithm": _alg_name(rdata.algorithm),
                "key_tag": _key_tag(rdata),
                "is_ksk": bool(rdata.flags & 0x0001),
                "is_zsk": bool(rdata.flags & 0x0100),
            })
    else:
        result["notes"].append("No DNSKEY at zone apex — DNSSEC likely not enabled.")

    ds_rrset = get_raw_rrset(domain, "DS", resolver)
    if ds_rrset:
        for rdata in ds_rrset:
            result["ds"].append({
                "key_tag": rdata.key_tag,
                "algorithm": _alg_name(rdata.algorithm),
                "digest_type": rdata.digest_type,
                "digest": rdata.digest.hex()[:32] + "...",
            })

    # RRSIG presence on A — query RRSIG explicitly (RRset has no .rrsig attribute).
    a_rrset = get_raw_rrset(domain, "A", resolver)
    if a_rrset is not None:
        sig_records = query(domain, "RRSIG", resolver)
        a_sigs = [s for s in sig_records
                  if s.split() and s.split()[0].upper() == "A"]
        if a_sigs:
            result["rrsig_present"] = True
            for sig in a_sigs:
                try:
                    parts = sig.split()
                    exp = _datetime_from_epoch(int(parts[4]))
                    if exp and exp < datetime.now(timezone.utc):
                        result["signature_issues"].append(
                            f"A RRset RRSIG expired at {exp.isoformat()}"
                        )
                except Exception:  # noqa: BLE001
                    pass

    if get_raw_rrset(domain, "NSEC3PARAM", resolver):
        result["nsec3"] = True
    if get_raw_rrset(domain, "NSEC", resolver):
        result["nsec"] = True

    if result["dnskey"] and result["ds"]:
        result["validated"] = (
            "likely_signed" if not result["signature_issues"] else "signed_with_issues"
        )
    elif result["dnskey"] and not result["ds"]:
        result["validated"] = "island_of_security (no DS at parent)"
    elif result["ds"] and not result["dnskey"]:
        result["validated"] = "broken (DS present, no DNSKEY)"
    else:
        result["validated"] = "unsigned"

    result["notes"].append(
        "Full cryptographic DNSSEC validation requires a validating resolver; "
        "this assessment reports configuration presence and signature metadata only."
    )
    return result


def _key_tag(rdata) -> int:
    try:
        rd = rdata.to_wire()
        if rdata.algorithm == 1:
            return 0
        ac = 0
        for i, b in enumerate(rd):
            ac += b << (8 if i % 2 == 0 else 0)
        ac += (ac >> 16) & 0xFFFF
        return ac & 0xFFFF
    except Exception:  # noqa: BLE001
        return 0


def _datetime_from_epoch(epoch: int):
    try:
        return datetime.fromtimestamp(epoch, tz=timezone.utc)
    except Exception:  # noqa: BLE001
        return None