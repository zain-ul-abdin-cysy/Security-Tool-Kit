"""Risk engine: convert DNS assessment results into findings and a 0–100 score."""

from config import SEVERITY_WEIGHTS, SEVERITY_ORDER


def _finding(title, description, evidence, severity, risk, remediation,
             confidence="High", category="DNS"):
    return {
        "title": title, "description": description, "evidence": evidence,
        "severity": severity, "risk": risk, "remediation": remediation,
        "confidence": confidence, "category": category,
    }


def build_findings(results: dict) -> list[dict]:
    f = []
    email = results.get("email", {})
    dnssec = results.get("dnssec", {})
    core = results.get("dns_core", {})

    # ---------------- Email security ----------------
    spf = email.get("spf", {})
    if not spf.get("present"):
        f.append(_finding(
            "Missing SPF record",
            "No SPF (v=spf1) TXT record was found, allowing any sender to spoof the domain.",
            "TXT query returned no v=spf1 record.",
            "High", "Without SPF, receivers cannot verify sender authorization.",
            "Publish an SPF record ending with -all once all senders are enumerated.",
            "High", "Email Security",
        ))
    else:
        if spf.get("policy") == "+all":
            f.append(_finding(
                "SPF policy is +all",
                "SPF '+all' explicitly authorizes any host to send mail for the domain.",
                spf.get("raw"), "Critical", "Complete spoofing possible.",
                "Replace '+all' with '-all' after enumerating legitimate senders.",
                "High", "Email Security",
            ))
        elif spf.get("policy") == "?all":
            f.append(_finding(
                "SPF policy is neutral (?all)",
                "SPF '?all' provides no enforcement.",
                spf.get("raw"), "Medium", "Spoofing detection is not enforced.",
                "Use '-all' for hard fail once sender list is finalized.",
                "High", "Email Security",
            ))
        if spf.get("multiple_spf"):
            f.append(_finding(
                "Multiple SPF records",
                "More than one v=spf1 record was found; per RFC 7208 this is invalid.",
                "Multiple v=spf1 TXT records present.",
                "Medium", "Receivers may treat SPF as PermError.",
                "Consolidate to a single SPF record.",
                "High", "Email Security",
            ))

    dmarc = email.get("dmarc", {})
    if not dmarc.get("present"):
        f.append(_finding(
            "Missing DMARC record",
            "No DMARC record at _dmarc.<domain>.",
            "TXT _dmarc query returned no v=DMARC1.",
            "High", "No policy for handling failed SPF/DKIM; spoofing not gated.",
            "Publish DMARC with p=quarantine/reject and rua reporting.",
            "High", "Email Security",
        ))
    else:
        if dmarc.get("policy") == "none":
            f.append(_finding(
                "DMARC policy is p=none",
                "DMARC is in monitoring-only mode.",
                dmarc.get("raw"), "Medium",
                "Spoofed mail is not rejected/quarantined by receivers.",
                "Move to p=quarantine then p=reject once aligned traffic is verified.",
                "High", "Email Security",
            ))
        elif dmarc.get("policy") not in ("quarantine", "reject"):
            f.append(_finding(
                "DMARC policy is weak or unspecified",
                f"DMARC p={dmarc.get('policy')!r} does not enforce.",
                dmarc.get("raw"), "Medium", "Weak sender policy.",
                "Use p=quarantine or p=reject.", "High", "Email Security",
            ))
        if not dmarc.get("has_rua"):
            f.append(_finding(
                "DMARC has no rua reporting address",
                "Aggregate reporting is not configured.",
                dmarc.get("raw"), "Low",
                "Limited visibility into spoofing attempts.",
                "Add rua=mailto:dmarc-reports@yourdomain.",
                "High", "Email Security",
            ))

    if not email.get("mta_sts", {}).get("txt_present"):
        f.append(_finding(
            "MTA-STS not configured",
            "No MTA-STS TXT record was found at _mta-sts.<domain>.",
            "TXT _mta-sts query returned nothing.",
            "Low", "Opportunistic SMTP TLS downgrade attacks are not mitigated.",
            "Publish MTA-STS TXT + policy for enforced SMTP TLS.",
            "High", "Email Security",
        ))
    if not email.get("tls_rpt", {}).get("present"):
        f.append(_finding(
            "TLS-RPT not configured",
            "No TLS-RPT TXT record was found at _smtp._tls.<domain>.",
            "TXT _smtp._tls query returned nothing.",
            "Informational", "No SMTP TLS reporting visibility.",
            "Publish a TLS-RPT record to receive TLS failure reports.",
            "High", "Email Security",
        ))

    # ---------------- DNSSEC ----------------
    if dnssec.get("validated") == "unsigned":
        f.append(_finding(
            "DNSSEC not enabled",
            "No DNSKEY/DS records were found, so DNS answers are not cryptographically protected.",
            "No DNSKEY at apex and no DS at parent.",
            "Medium", "Responses are vulnerable to cache poisoning without DNSSEC.",
            "Enable DNSSEC at the registrar and publish DS at the parent.",
            "High", "DNSSEC",
        ))
    elif dnssec.get("validated") == "broken (DS present, no DNSKEY)":
        f.append(_finding(
            "Broken DNSSEC chain",
            "DS exists at the parent but no DNSKEY is published at the apex.",
            "DS without matching DNSKEY.",
            "High", "Validating resolvers will return SERVFAIL for all records.",
            "Restore DNSKEY records or remove the DS at the parent.",
            "High", "DNSSEC",
        ))
    for issue in dnssec.get("signature_issues", []):
        f.append(_finding(
            "DNSSEC signature issue", issue, issue, "High",
            "Expired signatures break validation.",
            "Re-sign the zone promptly.", "Medium", "DNSSEC",
        ))

    # ---------------- Records integrity ----------------
    ns = core.get("records", {}).get("NS") or []
    if not ns:
        f.append(_finding(
            "No NS records at apex",
            "The apex does not advertise NS records.",
            "NS query returned nothing.",
            "High", "Zone delegation is broken or the domain is not properly hosted.",
            "Publish at least two NS records at the registrar and zone apex.",
            "High", "DNS",
        ))
    elif len(ns) == 1:
        f.append(_finding(
            "Single NS record",
            "Only one nameserver is advertised; zone is a single point of failure.",
            ns[0], "Medium", "DNS outage if that nameserver fails.",
            "Publish at least two nameservers in different networks.",
            "High", "DNS",
        ))

    mx = core.get("records", {}).get("MX") or []
    if not mx:
        f.append(_finding(
            "No MX records",
            "The domain cannot receive email (or MX is misconfigured).",
            "MX query returned nothing.",
            "Informational", "Mail delivery will fail; SPF/DMARC checks are moot if not used.",
            "If email is intentional, publish MX records.",
            "High", "DNS",
        ))
    elif len(mx) == 1:
        f.append(_finding(
            "Single MX record",
            "Only one mail exchanger is configured.",
            mx[0], "Low", "No mail failover.",
            "Configure a backup MX (consider mail priority scheme).",
            "High", "DNS",
        ))

    caa = core.get("records", {}).get("CAA") or []
    if not caa:
        f.append(_finding(
            "No CAA records",
            "CAA record restricts which CAs may issue certificates for this domain.",
            "CAA query returned nothing.",
            "Low", "Any CA can issue a certificate for this domain.",
            "Publish CAA records listing your approved CA(s).",
            "High", "DNS",
        ))

    if not core.get("records", {}).get("AAAA"):
        f.append(_finding(
            "No AAAA record",
            "No IPv6 address is advertised.",
            "AAAA query returned nothing.",
            "Informational", "IPv6 clients fall back to IPv4.",
            "Publish AAAA if you plan to support IPv6.",
            "High", "DNS",
        ))

    # ---------------- Covert-channel indicators ----------------
    for indicator in (results.get("covert", {}).get("indicators") or [])[:3]:
        f.append(_finding(
            "Covert-channel indicator", indicator, indicator,
            "Informational",
            "Requires manual investigation; not a confirmed vulnerability.",
            "Review DNS logs for the involved record; baseline traffic.",
            "Low", "Covert Channel",
        ))

    # ---------------- Deceptive-domain indicators ----------------
    for ind in (results.get("deceptive", {}).get("indicators") or []):
        f.append(_finding(
            "Deceptive-domain indicator", ind, ind, "Informational",
            "Informational — not a confirmed finding.",
            "Manually verify ownership and branding.",
            "Low", "Deceptive Domain",
        ))

    return f


def score(findings: list[dict]) -> dict:
    base = 100
    penalty = 0
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        sev = f["severity"]
        counts[sev] = counts.get(sev, 0) + 1
        if sev in SEVERITY_WEIGHTS:
            penalty += SEVERITY_WEIGHTS[sev]

    final = max(0, min(100, base - penalty))
    grade = ("A" if final >= 90 else "B" if final >= 80 else "C" if final >= 70
             else "D" if final >= 60 else "E" if final >= 50 else "F")
    return {
        "score": final, "grade": grade, "counts": counts, "penalty": penalty,
        "methodology": (
            "Score = 100 − Σ(severity_weights). Weights: "
            f"Critical={SEVERITY_WEIGHTS['Critical']}, "
            f"High={SEVERITY_WEIGHTS['High']}, "
            f"Medium={SEVERITY_WEIGHTS['Medium']}, "
            f"Low={SEVERITY_WEIGHTS['Low']}. "
            "Informational findings do not affect the score. "
            "Result is clamped to 0–100."
        ),
    }


def remediation_list(findings: list[dict]) -> list[dict]:
    seen, out = set(), []
    for f in findings:
        key = (f["severity"], f["remediation"])
        if key in seen:
            continue
        seen.add(key)
        out.append({"severity": f["severity"], "action": f["remediation"]})
    rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    out.sort(key=lambda x: rank.get(x["severity"], 99))
    return out