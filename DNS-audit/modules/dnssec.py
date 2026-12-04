"""DNSSEC assessment with chain-of-trust and cryptographic validation."""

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


def _alg_name(a: int) -> str:
    return _ALGS.get(a, f"Unknown({a})")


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
    }

    # DNSKEY at apex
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
            })
    else:
        out["notes"].append("No DNSKEY at zone apex.")

    # DS at parent (resolver chases it)
    ds = query_ex(domain, "DS", resolver)
    if ds.ok and ds.rrset is not None:
        for rdata in ds.rrset:
            out["ds"].append({
                "key_tag": rdata.key_tag,
                "algorithm": _alg_name(rdata.algorithm),
                "digest_type": rdata.digest_type,
                "digest": rdata.digest.hex()[:32] + "...",
            })

    # Match DS key tags against DNSKEY key tags
    if out["dnskey"] and out["ds"]:
        dns_key_tags = {k["key_tag"] for k in out["dnskey"]}
        ds_key_tags = {d["key_tag"] for d in out["ds"]}
        out["key_tag_match"] = bool(dns_key_tags & ds_key_tags)
        if not out["key_tag_match"]:
            out["signature_issues"].append(
                "No DS key tag matches a DNSKEY key tag — broken chain."
            )

    # RRSIG on A and cryptographic validation
    a = query_ex(domain, "A", resolver, want_dnssec=True)
    if a.ok and a.rrset is not None:
        sig_rrsets = []
        # RRSIGs accompany the RRset when DO bit is set
        try:
            for sig in a.rrset.covers:
                pass
        except Exception:  # noqa: BLE001
            pass
        # dnspython populates sigs on `answer.response.answer`
        try:
            answer_rrsets = a.rrset.response.answer
            for rrset in answer_rrsets:
                if rrset.rdtype == dns.rdatatype.RRSIG:
                    sig_rrsets.extend(list(rrset))
        except Exception:  # noqa: BLE001
            pass

        if sig_rrsets:
            out["rrsig_present"] = True
            now = datetime.now(timezone.utc)
            valid_sigs = []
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
                    valid_sigs.append(sig)
                except Exception:  # noqa: BLE001
                    continue

            # Attempt cryptographic validation against apex DNSKEYs
            if valid_sigs and dk.ok and dk.rrset is not None:
                dnssec_ok = True
                for sig in valid_sigs:
                    try:
                        dns.dnssec.validate(a.rrset, sig, {dns.name.from_text(domain): dk.rrset})
                        out["crypto_valid"] = True
                        break
                    except Exception as exc:  # noqa: BLE001
                        dnssec_ok = False
                        out["signature_issues"].append(
                            f"Cryptographic validation failed: {exc}"
                        )
                if dnssec_ok is False and out["crypto_valid"] is None:
                    out["crypto_valid"] = False

    # NSEC / NSEC3 presence at apex (informational — most zones don't
    # expose these at apex unless denial-of-existence is triggered).
    if query_ex(domain, "NSEC3PARAM", resolver).ok:
        out["nsec3"] = True
    if query_ex(domain, "NSEC", resolver).ok:
        out["nsec"] = True

    # Composite verdict
    if out["crypto_valid"] is True:
        out["validated"] = "valid"
    elif out["crypto_valid"] is False:
        out["validated"] = "invalid"
    elif out["dnskey"] and out["ds"] and out["key_tag_match"]:
        out["validated"] = "signed (crypto unverified)"
    elif out["dnskey"] and not out["ds"]:
        out["validated"] = "island_of_security (no DS at parent)"
    elif out["ds"] and not out["dnskey"]:
        out["validated"] = "broken (DS present, no DNSKEY)"
    elif not out["dnskey"] and not out["ds"]:
        out["validated"] = "unsigned"
    else:
        out["validated"] = "indeterminate"

    out["notes"].append(
        "Cryptographic validation uses the apex DNSKEY RRset. "
        "Full chain-of-trust validation additionally requires validating "
        "each link to the root; failures there are reported by the resolver, not this tool."
    )
    return out