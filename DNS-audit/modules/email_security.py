"""SPF, DKIM, DMARC, BIMI, MTA-STS, TLS-RPT assessment (DNS-only)."""

import re

from config import (
    DKIM_SELECTORS, BIMI_DEFAULT_SELECTOR, DMARC_SUBDOMAIN,
    MTA_STS_SUBDOMAIN, TLS_RPT_SUBDOMAIN,
)
from utils.helpers import query, make_resolver
from utils.logger import get_logger

log = get_logger("email_security")


def _extract_txt_strings(raw_records: list[str]) -> list[str]:
    out = []
    for raw in raw_records:
        joined = "".join(re.findall(r'"([^"]*)"', raw)) or raw.strip('"')
        out.append(joined)
    return out


def check_spf(domain: str) -> dict:
    resolver = make_resolver()
    txts = _extract_txt_strings(query(domain, "TXT", resolver))
    spf = next((t for t in txts if t.lower().startswith("v=spf1")), None)
    if not spf:
        return {"present": False, "raw": None, "policy": None, "strength": "Missing"}

    tokens = spf.split()
    all_token = next((t for t in tokens if t.lower().endswith("all")), None)
    if all_token == "+all":
        strength = "Critical — +all allows anyone to send"
    elif all_token == "?all":
        strength = "Weak — ?all is neutral"
    elif all_token == "~all":
        strength = "Soft-fail (~all) — acceptable but spoofable"
    elif all_token == "-all":
        strength = "Strong — hard-fail (-all)"
    else:
        strength = "No 'all' mechanism found"

    lookup_count = sum(
        1 for t in tokens
        if t.lower().startswith(("include:", "exists:"))
        or t.lower() in ("a", "mx", "ptr")
    )
    return {
        "present": True,
        "raw": spf,
        "policy": all_token,
        "strength": strength,
        "lookup_count": lookup_count,
        "multiple_spf": sum(1 for t in txts if t.lower().startswith("v=spf1")) > 1,
    }


def check_dmarc(domain: str) -> dict:
    resolver = make_resolver()
    target = f"{DMARC_SUBDOMAIN}.{domain}"
    txts = _extract_txt_strings(query(target, "TXT", resolver))
    dmarc = next((t for t in txts if t.lower().startswith("v=dmarc1")), None)
    if not dmarc:
        return {"present": False, "raw": None, "policy": None, "strength": "Missing"}

    tags = {}
    for part in dmarc.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()

    policy = tags.get("p", "").lower()
    strength_map = {
        "none": "Weak — p=none only monitors",
        "quarantine": "Moderate — p=quarantine",
        "reject": "Strong — p=reject",
        "": "Unspecified policy",
    }
    return {
        "present": True,
        "raw": dmarc,
        "policy": policy,
        "strength": strength_map.get(policy, f"Unknown policy {policy!r}"),
        "tags": tags,
        "has_rua": "rua" in tags,
        "has_ruf": "ruf" in tags,
        "pct": tags.get("pct", "100"),
    }


def check_dkim(domain: str, selectors: list[str] | None = None) -> dict:
    """Probe common DKIM selectors. Absence is inconclusive, not 'missing'."""
    resolver = make_resolver()
    selectors = selectors or DKIM_SELECTORS
    found = []
    for sel in selectors:
        name = f"{sel}._domainkey.{domain}"
        records = query(name, "TXT", resolver)
        if records:
            joined = "".join(re.findall(r'"([^"]*)"', records[0])) or records[0]
            if "v=dkim1" in joined.lower() or "p=" in joined.lower():
                found.append({"selector": sel, "record": joined[:300]})
    return {
        "selectors_tried": selectors,
        "found": found,
        "conclusive": bool(found),
        "note": (
            "DKIM selectors are not discoverable via DNS unless known; "
            "absence here is inconclusive."
        ),
    }


def check_bimi(domain: str) -> dict:
    resolver = make_resolver()
    name = f"{BIMI_DEFAULT_SELECTOR}._bimi.{domain}"
    records = _extract_txt_strings(query(name, "TXT", resolver))
    bimi = next((t for t in records if t.lower().startswith("v=bimi1")), None)
    return {"present": bool(bimi), "raw": bimi}


def check_mta_sts(domain: str) -> dict:
    resolver = make_resolver()
    name = f"{MTA_STS_SUBDOMAIN}.{domain}"
    records = _extract_txt_strings(query(name, "TXT", resolver))
    txt = next((t for t in records if "v=stsv1" in t.lower()), None)
    return {"txt_present": bool(txt), "txt_raw": txt}


def check_tls_rpt(domain: str) -> dict:
    resolver = make_resolver()
    name = f"{TLS_RPT_SUBDOMAIN}.{domain}"
    records = _extract_txt_strings(query(name, "TXT", resolver))
    rpt = next((t for t in records if "v=tlsrptv1" in t.lower()), None)
    return {"present": bool(rpt), "raw": rpt}


def assess(domain: str, dkim_selectors: list[str] | None = None) -> dict:
    return {
        "domain": domain,
        "spf": check_spf(domain),
        "dmarc": check_dmarc(domain),
        "dkim": check_dkim(domain, dkim_selectors),
        "bimi": check_bimi(domain),
        "mta_sts": check_mta_sts(domain),
        "tls_rpt": check_tls_rpt(domain),
    }