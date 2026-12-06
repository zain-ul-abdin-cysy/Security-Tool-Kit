"""Passive DNS-tunneling / covert-channel indicators."""

import re
import secrets

from config import (
    HIGH_ENTROPY_THRESHOLD, LONG_LABEL_THRESHOLD, MAX_TXT_SIZE,
    TXT_ENTROPY_THRESHOLD, SUBDOMAIN_WILDCARD_PROBES,
)
from utils.helpers import (
    make_resolver, query_ex, shannon_entropy, extract_txt_strings,
)
from utils.logger import get_logger

log = get_logger("covert_channel")

_B64_RE = re.compile(r"^[A-Za-z0-9+/=]{20,}$")
_B32_RE = re.compile(r"^[A-Z2-7=]{20,}$")


def _looks_encoded(s: str) -> str | None:
    if _B64_RE.match(s):
        return "base64-like"
    if _B32_RE.match(s):
        return "base32-like"
    return None


def assess(domain: str, resolver=None) -> dict:
    resolver = resolver or make_resolver()
    indicators: list[str] = []
    evidence: list[dict] = []

    # 1. TXT records
    res = query_ex(domain, "TXT", resolver)
    txt_sizes = []
    if res.ok:
        for joined in extract_txt_strings(res.records):
            txt_sizes.append(len(joined))
            if len(joined) > MAX_TXT_SIZE:
                indicators.append(
                    f"TXT record unusually large ({len(joined)} chars)."
                )
                evidence.append({"type": "TXT", "value": joined[:120] + "…"})
            ent = shannon_entropy(joined)
            if ent > TXT_ENTROPY_THRESHOLD and len(joined) > 50:
                indicators.append(
                    f"High-entropy TXT ({ent:.2f}, {len(joined)} chars) — "
                    "possible encoded payload."
                )
            enc = _looks_encoded(joined)
            if enc:
                indicators.append(
                    f"TXT looks {enc} — verify it is a legitimate DKIM/SPF record."
                )

    # 2. Long / high-entropy labels in NS / MX / CNAME
    for rtype in ("NS", "MX", "CNAME"):
        q = query_ex(domain, rtype, resolver)
        if not q.ok:
            continue
        for rec in q.records:
            host = rec.split()[-1].rstrip(".") if rtype != "CNAME" else rec.rstrip(".")
            for label in host.split("."):
                if len(label) > LONG_LABEL_THRESHOLD:
                    indicators.append(
                        f"{rtype} label unusually long ({len(label)}): {label[:60]}…"
                    )
                if len(label) > 20 and shannon_entropy(label) > HIGH_ENTROPY_THRESHOLD:
                    indicators.append(
                        f"{rtype} label high entropy ({label[:40]}…) — inspect."
                    )

    # 3. Wildcard probe — multi-probe, majority vote
    wildcard = None
    positive = 0
    for _ in range(SUBDOMAIN_WILDCARD_PROBES):
        probe = f"nx-{secrets.token_hex(6)}.{domain}"
        wres = query_ex(probe, "A", resolver)
        if wres.status == "ok":
            positive += 1
    if positive >= max(1, SUBDOMAIN_WILDCARD_PROBES - 1):
        wildcard = True
        indicators.append(
            "Wildcard DNS answers arbitrary subdomains — common in CDNs, "
            "but also used by tunnels; verify intent."
        )
    elif positive == 0:
        wildcard = False

    # 4. Subdomain depth on NS hostnames
    ns_q = query_ex(domain, "NS", resolver)
    if ns_q.ok:
        for rec in ns_q.records:
            depth = rec.rstrip(".").count(".") + 1
            if depth > 5:
                indicators.append(
                    f"NS hostname with unusual depth ({depth} labels): "
                    f"{rec.rstrip('.')}"
                )

    return {
        "indicators": indicators,
        "evidence": evidence,
        "wildcard_detected": wildcard,
        "txt_record_sizes": txt_sizes,
        "note": (
            "These are passive indicators only. Confirmed DNS tunneling "
            "requires DNS traffic logs and volume baselining — a single "
            "suspicious record is not a confirmation."
        ),
    }