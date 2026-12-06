"""DNSSEC assessment with DS/DNSKEY/RRSIG verification (partial chain)."""

from datetime import datetime, timezone

import dns.dnssec
import dns.name
import dns.rdatatype

from utils.helpers import make_resolver, query_ex
from utils.logger import get_logger

log = get_logger("dnssec")

_ALGS = {
    1: "RSAMD5", 5: "RSASHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256",
    10: "RSASHA512", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384",
    15: "ED25519", 16: "ED448",
}
_SUPPORTED_ALGS = {5, 7, 8, 10, 13, 14, 15, 16}
_DIGEST_NAMES = {1: "SHA1", 2: "SHA256", 4: "SHA384"}


def _alg_name(a: int) -> str:
    return _ALGS.get(a, f"Unknown({a})")


def _extract_sigs(answer) -> list:
    """Pull RRSIG rdata out of a resolved answer."""
    sigs = []
    try:
        for rrset in answer.rrset.response.answer:
            if rrset.rdtype == dns.rdatatype.RRSIG:
                sigs.extend(list(rrset))
    except Exception:  # noqa: BLE001
        pass
    return sigs


def _ds_digest_matches(ds_rdata, dnskey_rdata, owner_name) -> bool:
    """Compute DS digest from DNSKEY and compare to DS digest (RFC 4034 §5.1.4)."""
    try:
        computed = dns.dnssec.make_ds(owner_name, dnskey_rdata, ds_rdata.digest_type)
        return computed.digest == ds_rdata.digest
    except Exception:  # noqa: BLE001
        return False


def assess(domain: str, resolver=None) -> dict:
    resolver = resolver or make_resolver()
    out = {
        "domain": domain,
        "dnskey": [], "ds": [], "rrsig": {},
        "rrsig_present": False,
        "nsec": False, "nsec3": False,
        "validated": "indeterminate",
        "signature_issues": [],
        "notes": [],
        "key_tag_match": None,
        "crypto_valid": None,
        # New structured fields
        "ds_match": None,
        "dnskey_valid": None,
        "rrset_signature_valid": None,
        "chain_of_trust_valid": None,
        "validation_status": "indeterminate",
        "partial": True,
    }

    # ---- DNSKEY ----
    dk = query_ex(domain, "DNSKEY", resolver, want_dnssec=True)
    if dk.ok and dk.rrset is not None:
        for rdata in dk.rrset:
            try:
                kt = dns.dnssec.key_id(rdata)
            except Exception:  # noqa: BLE001
                kt = 0
            zone = bool(rdata.flags & 0x0100)
            sep = bool(rdata.flags & 0x0001)
            out["dnskey"].append({
                "flags": rdata.flags,
                "protocol": getattr(rdata, "protocol", 3),
                "algorithm": _alg_name(rdata.algorithm),
                "algorithm_id": rdata.algorithm,
                "key_tag": kt,
                "is_ksk": zone and sep,
                "is_zsk": zone and not sep,
                "_rdata": rdata,
            })
    else:
        out["notes"].append("No DNSKEY at zone apex.")

    # ---- DS ----
    ds = query_ex(domain, "DS", resolver)
    if ds.ok and ds.rrset is not None:
        for rdata in ds.rrset:
            out["ds"].append({
                "key_tag": rdata.key_tag,
                "algorithm": _alg_name(rdata.algorithm),
                "digest_type": _DIGEST_NAMES.get(rdata.digest_type,
                                                  str(rdata.digest_type)),
                "digest": rdata.digest.hex()[:32] + "...",
                "_rdata": rdata,
            })

    # ---- DS ↔ DNSKEY match (key tag AND digest) ----
    if out["dnskey"] and out["ds"]:
        kt_set = {k["key_tag"] for k in out["dnskey"]}
        ds_kt = {d["key_tag"] for d in out["ds"]}
        out["key_tag_match"] = bool(kt_set & ds_kt)
        if not out["key_tag_match"]:
            out["signature_issues"].append(
                "No DS key tag matches a DNSKEY key tag — broken chain."
            )
        digest_ok = False
        for d in out["ds"]:
            for k in out["dnskey"]:
                if k["key_tag"] != d["key_tag"]:
                    continue
                if k["algorithm_id"] not in _SUPPORTED_ALGS:
                    out["notes"].append(
                        f"DS algorithm {k['algorithm']} unsupported by local validator."
                    )
                    continue
                
                # FIX B1: Use the zone apex as the owner name
                owner = dns.name.from_text(domain)
                if _ds_digest_matches(d["_rdata"], k["_rdata"], owner):
                    digest_ok = True
                    break
            if digest_ok:
                break
        out["ds_match"] = digest_ok
        if not digest_ok:
            out["signature_issues"].append("DS digest does not match any DNSKEY.")

    # ---- DNSKEY RRset self-signature ----
    if dk.ok and dk.rrset is not None:
        sig_rrsets = _extract_sigs(dk)
        if sig_rrsets:
            try:
                dns.dnssec.validate(
                    dk.rrset,
                    sig_rrsets[0],
                    {dns.name.from_text(domain): dk.rrset},
                )
                out["dnskey_valid"] = True
            except Exception as exc:  # noqa: BLE001
                out["dnskey_valid"] = False
                out["signature_issues"].append(
                    f"DNSKEY RRset signature invalid: {exc}"
                )
        else:
            out["dnskey_valid"] = False
            out["signature_issues"].append("No RRSIG covering DNSKEY RRset.")

    # ---- A RRset signature ----
    a = query_ex(domain, "A", resolver, want_dnssec=True)
    if a.ok and a.rrset is not None:
        sig_rrsets = _extract_sigs(a)
        if sig_rrsets:
            out["rrsig_present"] = True
            now = datetime.now(timezone.utc)
            for sig in sig_rrsets:
                try:
                    exp = datetime.fromtimestamp(sig.expiration, tz=timezone.utc)
                    inc = datetime.fromtimestamp(sig.inception, tz=timezone.utc)
                    if exp < now:
                        out["signature_issues"].append(
                            f"RRSIG expired {exp.isoformat()}"
                        )
                        continue
                    if inc > now:
                        out["signature_issues"].append(
                            f"RRSIG not yet valid (inception {inc.isoformat()})"
                        )
                        continue
                except Exception:  # noqa: BLE001
                    continue
                if dk.ok and dk.rrset is not None:
                    try:
                        dns.dnssec.validate(
                            a.rrset, sig,
                            {dns.name.from_text(domain): dk.rrset},
                        )
                        out["rrset_signature_valid"] = True
                        out["crypto_valid"] = True
                        break
                    except Exception as exc:  # noqa: BLE001
                        out["rrset_signature_valid"] = False
                        out["crypto_valid"] = False
                        out["signature_issues"].append(
                            f"A RRset signature invalid: {exc}"
                        )

    # ---- NSEC / NSEC3 ----
    if query_ex(domain, "NSEC3PARAM", resolver).ok:
        out["nsec3"] = True
    if query_ex(domain, "NSEC", resolver).ok:
        out["nsec"] = True

    # ---- Chain of trust (partial) ----
    if (out["ds_match"] is True and out["dnskey_valid"] is True
            and out["rrset_signature_valid"] is True):
        out["chain_of_trust_valid"] = None
        out["notes"].append(
            "Local DS/DNSKEY/RRSIG checks pass, but parent-to-root chain "
            "was NOT validated — full chain-of-trust status is unknown."
        )
    elif (out["ds_match"] is False or out["dnskey_valid"] is False
          or out["rrset_signature_valid"] is False):
        out["chain_of_trust_valid"] = False
    else:
        out["chain_of_trust_valid"] = None

      # Granular delegation status
    if out["dnskey"] and out["ds"]:
        if out["ds_match"] is True:
            out["delegation_status"] = "in_chain"
        else:
            out["delegation_status"] = "broken"
    elif out["dnskey"] and not out["ds"]:
        out["delegation_status"] = "missing"
    elif out["ds"] and not out["dnskey"]:
        out["delegation_status"] = "broken"
    else:
        out["delegation_status"] = "missing"

    # Composite verdict
    if out["chain_of_trust_valid"] is True:
        out["validation_status"] = "valid"
    elif out["chain_of_trust_valid"] is False:
        out["validation_status"] = "invalid"
    elif not out["dnskey"] and not out["ds"]:
        out["validation_status"] = "unsigned"
    elif out["dnskey"] and not out["ds"]:
        out["validation_status"] = "island_of_security"
    elif out["ds"] and not out["dnskey"]:
        out["validation_status"] = "broken"
        out["chain_of_trust_valid"] = False
    else:
        out["validation_status"] = "partial"

    # Signature failure reason (used by risk_scoring for severity differentiation)
    if out["rrset_signature_valid"] is False and out["signature_issues"]:
        out["signature_failure_reason"] = out["signature_issues"][0]

    out["validated"] = {
        "valid": "valid",
        "invalid": "invalid",
        "unsigned": "unsigned",
        "island_of_security": "island_of_security (no DS at parent)",
        "broken": "broken (DS present, no DNSKEY)",
        "partial": "signed (crypto unverified)",
    }.get(out["validation_status"], "indeterminate")

    # Strip internal _rdata before returning
    for k in out["dnskey"]:
        k.pop("_rdata", None)
    for d in out["ds"]:
        d.pop("_rdata", None)
    return out