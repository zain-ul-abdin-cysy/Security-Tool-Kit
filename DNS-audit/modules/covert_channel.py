"""Passive DNS-tunneling / covert-channel indicators."""

import re
import secrets

from config import HIGH_ENTROPY_THRESHOLD, LONG_LABEL_THRESHOLD, MAX_TXT_SIZE
from utils.helpers import query, shannon_entropy, make_resolver
from utils.logger import get_logger

log = get_logger("covert_channel")


def assess(domain: str) -> dict:
    resolver = make_resolver()
    findings = []

    # 1. TXT records — size and entropy
    txts_raw = query(domain, "TXT", resolver)
    txt_sizes = []
    for raw in txts_raw:
        joined = "".join(re.findall(r'"([^"]*)"', raw)) or raw
        if len(joined) > MAX_TXT_SIZE:
            findings.append(
                f"TXT record unusually large ({len(joined)} chars) — verify legitimacy."
            )
        ent = shannon_entropy(joined)
        if ent > 4.5 and len(joined) > 50:
            findings.append(
                f"TXT record with high entropy ({ent:.2f}) — possible encoded payload."
            )
        txt_sizes.append(len(joined))

    # 2. Long / high-entropy labels in NS/MX/CNAME
    for rtype in ("NS", "MX", "CNAME"):
        for rec in query(domain, rtype, resolver):
            host = rec.split()[-1].rstrip(".") if rtype != "CNAME" else rec.rstrip(".")
            for label in host.split("."):
                if len(label) > LONG_LABEL_THRESHOLD:
                    findings.append(
                        f"{rtype} label unusually long ({len(label)}): {label[:60]}..."
                    )
                if len(label) > 20 and shannon_entropy(label) > HIGH_ENTROPY_THRESHOLD:
                    findings.append(
                        f"{rtype} label high entropy ({label[:40]}...) — inspect."
                    )

    # 3. Wildcard DNS probe
    probe = f"nx-{secrets.token_hex(4)}.{domain}"
    if query(probe, "A", resolver):
        findings.append(
            "Wildcard DNS appears to answer arbitrary subdomains — common in CDNs, "
            "but also used by tunnels; verify."
        )

    return {
        "indicators": findings,
        "txt_record_sizes": txt_sizes,
        "note": (
            "These are passive indicators only. A confirmed DNS-tunneling finding "
            "requires traffic analysis and volume baselining."
        ),
    }