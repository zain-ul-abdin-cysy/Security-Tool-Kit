"""SPF, DKIM, DMARC, BIMI, MTA-STS, TLS-RPT assessment (DNS-only)."""

import re

from config import (
    DKIM_SELECTORS, BIMI_DEFAULT_SELECTOR, DMARC_SUBDOMAIN,
    MTA_STS_SUBDOMAIN, TLS_RPT_SUBDOMAIN,
    SPF_MAX_LOOKUPS, SPF_MAX_RECURSION,
)
from utils.helpers import make_resolver, query_ex, extract_txt_strings
from utils.logger import get_logger

log = get_logger("email_security")

# ---------------- SPF ----------------

_MECHANISM_RE = re.compile(
    r"^(?P<qual>[+\-~?])?(?P<mech>all|include|a|mx|ptr|ip4|ip6|exists|redirect)"
    r"(?:[:=](?P<arg>\S+))?$",
    re.IGNORECASE,
)


def _parse_spf_tokens(record: str) -> list[dict]:
    tokens = []
    for tok in record.split():
        m = _MECHANISM_RE.match(tok)
        if m:
            tokens.append({
                "token": tok,
                "qualifier": m.group("qual") or "+",
                "mechanism": m.group("mech").lower(),
                "argument": m.group("arg"),
            })
    return tokens


def _spf_lookups(tokens: list[dict]) -> int:
    count = 0
    for t in tokens:
        m = t["mechanism"]
        if m in ("include", "exists", "redirect"):
            count += 1
        elif m in ("a", "mx", "ptr"):
            count += 1
        elif m in ("ip4", "ip6", "all"):
            continue
    return count


def check_spf(domain: str, resolver=None) -> dict:
    resolver = resolver or make_resolver()
    txts = extract_txt_strings(query_ex(domain, "TXT", resolver).records)
    spf_records = [t for t in txts if t.lower().startswith("v=spf1")]
    out = {
        "present": bool(spf_records),
        "raw": spf_records[0] if spf_records else None,
        "multiple": len(spf_records) > 1,
        "policy": None,
        "strength": None,
        "lookup_count": 0,
        "syntax_issues": [],
        "void_lookups": 0,
        "recursive_depth_exceeded": False,
    }
    if not spf_records:
        out["strength"] = "Missing"
        return out

    record = spf_records[0]
    tokens = _parse_spf_tokens(record)
    out["lookup_count"] = _spf_lookups(tokens)

    all_tokens = [t for t in tokens if t["mechanism"] == "all"]
    if all_tokens:
        q = all_tokens[-1]["qualifier"]
        out["policy"] = q + "all"
        out["strength"] = {
            "+": "Critical — +all authorizes everyone",
            "?": "Weak — ?all neutral",
            "~": "Soft-fail (~all) — spoofable",
            "-": "Strong — hard-fail (-all)",
        }.get(q, "Unknown")

    if out["lookup_count"] > SPF_MAX_LOOKUPS:
        out["syntax_issues"].append(
            f"DNS lookup count {out['lookup_count']} exceeds SPF limit of "
            f"{SPF_MAX_LOOKUPS} — receivers may PermError."
        )

    # Recursive include + void lookups (bounded)
    void, depth_exceeded = _spf_recursion_audit(
        domain, tokens, resolver, depth=0, budget={"lookups": 0},
    )
    out["void_lookups"] = void
    out["recursive_depth_exceeded"] = depth_exceeded

    return out


def _spf_recursion_audit(domain, tokens, resolver, depth, budget):
    void = 0
    if depth > SPF_MAX_RECURSION:
        return 0, True
    for t in tokens:
        if t["mechanism"] == "include" and t["argument"]:
            budget["lookups"] += 1
            inc = t["argument"]
            res = query_ex(inc, "TXT", resolver)
            if res.status == "empty" or (res.ok and not any(
                s.lower().startswith("v=spf1") for s in extract_txt_strings(res.records)
            )):
                void += 1
                continue
            sub = next(
                (s for s in extract_txt_strings(res.records)
                 if s.lower().startswith("v=spf1")), None
            )
            if sub:
                sub_tokens = _parse_spf_tokens(sub)
                sub_void, sub_exceeded = _spf_recursion_audit(
                    inc, sub_tokens, resolver, depth + 1, budget,
                )
                void += sub_void
                if sub_exceeded:
                    return void, True
        elif t["mechanism"] == "redirect" and t["argument"] and depth == 0:
            # redirect= acts like a terminal include
            budget["lookups"] += 1
            res = query_ex(t["argument"], "TXT", resolver)
            if res.status == "empty":
                void += 1
    return void, False


# ---------------- DMARC ----------------

_DMARC_KEYS = {"v", "p", "sp", "pct", "rua", "ruf", "adkim", "aspf", "fo",
               "rf", "ri", "np", "t"}


def _parse_tag_list(record: str) -> dict:
    tags = {}
    for part in record.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        tags[k.strip().lower()] = v.strip()
    return tags


def check_dmarc(domain: str, resolver=None) -> dict:
    resolver = resolver or make_resolver()
    target = f"{DMARC_SUBDOMAIN}.{domain}"
    res = query_ex(target, "TXT", resolver)
    txts = extract_txt_strings(res.records)
    dmarc = next((t for t in txts if t.lower().startswith("v=dmarc1")), None)
    out = {
        "present": bool(dmarc),
        "raw": dmarc,
        "policy": None,
        "sp": None,
        "pct": None,
        "adkim": None,
        "aspf": None,
        "has_rua": False,
        "has_ruf": False,
        "strength": None,
        "syntax_issues": [],
    }
    if not dmarc:
        out["strength"] = "Missing"
        return out

    tags = _parse_tag_list(dmarc)
    unknown = set(tags) - _DMARC_KEYS
    if unknown:
        out["syntax_issues"].append(f"Unknown DMARC tags: {sorted(unknown)}")
    if tags.get("v", "").lower() != "dmarc1":
        out["syntax_issues"].append("Missing or invalid v=DMARC1 version tag.")

    p = tags.get("p", "").lower()
    out["policy"] = p or None
    out["sp"] = tags.get("sp")
    out["pct"] = tags.get("pct", "100")
    out["adkim"] = tags.get("adkim", "r")
    out["aspf"] = tags.get("aspf", "r")
    out["has_rua"] = "rua" in tags
    out["has_ruf"] = "ruf" in tags
    out["strength"] = {
        "none": "Weak — p=none only monitors",
        "quarantine": "Moderate — p=quarantine",
        "reject": "Strong — p=reject",
        "": "Unspecified policy",
    }.get(p, f"Unknown policy {p!r}")

    try:
        if int(out["pct"]) < 100:
            out["syntax_issues"].append(
                f"pct={out['pct']} — DMARC applied to only part of traffic."
            )
    except (TypeError, ValueError):
        out["syntax_issues"].append(f"Invalid pct value: {out['pct']!r}")
    return out


# ---------------- DKIM ----------------

def _parse_dkim_record(record: str) -> dict:
    tags = _parse_tag_list(record)
    out = {
        "tags": tags,
        "has_v": tags.get("v", "").lower().startswith("dkim1"),
        "algorithm": tags.get("k", "rsa").lower(),
        "public_key": tags.get("p", ""),
        "revoked": tags.get("p", "") == "",
        "malformed": False,
        "notes": [],
    }
    if not out["has_v"]:
        out["notes"].append("Missing v=DKIM1 tag (some verifiers tolerate this).")
    if out["revoked"]:
        out["notes"].append("DKIM key is revoked (empty p= tag).")
    if not tags.get("p"):
        out["malformed"] = True
    if out["algorithm"] not in ("rsa", "ed25519"):
        out["notes"].append(f"Unusual key algorithm: {out['algorithm']}")
    return out


def check_dkim(domain: str, selectors: list[str] | None = None,
               resolver=None) -> dict:
    resolver = resolver or make_resolver()
    selectors = selectors or DKIM_SELECTORS
    found = []
    tried = []
    for sel in selectors:
        name = f"{sel}._domainkey.{domain}"
        res = query_ex(name, "TXT", resolver)
        tried.append(sel)
        if not res.ok:
            continue
        txts = extract_txt_strings(res.records)
        record = next(
            (t for t in txts if "v=dkim1" in t.lower() or "p=" in t.lower()),
            None,
        )
        if record:
            parsed = _parse_dkim_record(record)
            found.append({
                "selector": sel,
                "record": record[:300],
                "parsed": parsed,
            })
    return {
        "selectors_tried": tried,
        "found": found,
        "conclusive": bool(found),
        "note": (
            "DKIM selectors are not discoverable via DNS unless known; "
            "absence here is inconclusive, not a missing-DKIM finding."
        ),
    }


# ---------------- BIMI / MTA-STS / TLS-RPT ----------------

def check_bimi(domain: str, resolver=None) -> dict:
    resolver = resolver or make_resolver()
    name = f"{BIMI_DEFAULT_SELECTOR}._bimi.{domain}"
    res = query_ex(name, "TXT", resolver)
    bimi = next(
        (t for t in extract_txt_strings(res.records) if t.lower().startswith("v=bimi1")),
        None,
    )
    return {"present": bool(bimi), "raw": bimi, "status": res.status}


def check_mta_sts(domain: str, resolver=None) -> dict:
    resolver = resolver or make_resolver()
    name = f"{MTA_STS_SUBDOMAIN}.{domain}"
    res = query_ex(name, "TXT", resolver)
    txt = next(
        (t for t in extract_txt_strings(res.records) if "v=stsv1" in t.lower()),
        None,
    )
    return {"txt_present": bool(txt), "txt_raw": txt, "status": res.status}


def check_tls_rpt(domain: str, resolver=None) -> dict:
    resolver = resolver or make_resolver()
    name = f"{TLS_RPT_SUBDOMAIN}.{domain}"
    res = query_ex(name, "TXT", resolver)
    rpt = next(
        (t for t in extract_txt_strings(res.records) if "v=tlsrptv1" in t.lower()),
        None,
    )
    return {"present": bool(rpt), "raw": rpt, "status": res.status}


def assess(domain: str, dkim_selectors: list[str] | None = None,
           resolver=None) -> dict:
    resolver = resolver or make_resolver()
    return {
        "domain": domain,
        "spf": check_spf(domain, resolver),
        "dmarc": check_dmarc(domain, resolver),
        "dkim": check_dkim(domain, dkim_selectors, resolver),
        "bimi": check_bimi(domain, resolver),
        "mta_sts": check_mta_sts(domain, resolver),
        "tls_rpt": check_tls_rpt(domain, resolver),
    }