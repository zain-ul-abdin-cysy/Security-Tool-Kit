"""Risk engine: convert DNS assessment results into findings and a 0-100 score."""

import hashlib

from config import SEVERITY_WEIGHTS, SEVERITY_ORDER, CONFIDENCE_WEIGHT


def _finding(title, description, evidence, severity, risk, remediation,
             record, confidence="High", category="DNS", applicable=True):
    return {
        "title": title,
        "description": description,
        "evidence": evidence or "",
        "record": record or "",
        "severity": severity,
        "risk": risk,
        "remediation": remediation,
        "confidence": confidence,
        "category": category,
        "applicable": applicable,
    }


def _dedupe_key(f: dict) -> str:
    return hashlib.sha1(
        f"{f['category']}|{f['title']}|{f['record']}".encode()
    ).hexdigest()


def build_findings(results: dict) -> list[dict]:
    f: list[dict] = []
    email = results.get("email", {}) or {}
    dnssec = results.get("dnssec", {}) or {}
    core = results.get("dns_core", {}) or {}
    covert = results.get("covert", {}) or {}
    deceptive = results.get("deceptive", {}) or {}

    # ---------- SPF ----------
    spf = email.get("spf", {}) or {}
    if not spf.get("present"):
        f.append(_finding(
            "Missing SPF record",
            "No SPF (v=spf1) TXT record was found; any sender may spoof this domain.",
            "TXT query returned no v=spf1 record.",
            "High", "Receivers cannot verify sender authorization.",
            "Publish an SPF record ending with -all once all senders are enumerated.",
            "TXT", "High", "Email Security",
        ))
    else:
        pol = spf.get("policy")
        if pol == "+all":
            f.append(_finding(
                "SPF policy is +all",
                "SPF '+all' authorizes any host to send mail for this domain.",
                spf.get("raw"),
                "Critical", "Complete spoofing is possible.",
                "Replace '+all' with '-all' after enumerating legitimate senders.",
                "TXT", "High", "Email Security",
            ))
        elif pol == "?all":
            f.append(_finding(
                "SPF policy is neutral (?all)",
                "SPF '?all' provides no enforcement.",
                spf.get("raw"),
                "Medium", "Spoofing detection is not enforced.",
                "Use '-all' once the sender list is finalized.",
                "TXT", "High", "Email Security",
            ))
        elif pol == "~all":
            f.append(_finding(
                "SPF policy is soft-fail (~all)",
                "~all marks unauthorized mail as suspicious but does not reject it.",
                spf.get("raw"),
                "Low", "Some receivers will still accept spoofed mail.",
                "Consider '-all' once confident in the sender list.",
                "TXT", "High", "Email Security",
            ))
        if spf.get("multiple"):
            f.append(_finding(
                "Multiple SPF records",
                "More than one v=spf1 record exists; per RFC 7208 this is invalid.",
                spf.get("raw"),
                "Medium", "Receivers may treat SPF as PermError.",
                "Consolidate to a single SPF record.",
                "TXT", "High", "Email Security",
            ))
        if spf.get("lookup_count", 0) > 10:
            f.append(_finding(
                "SPF exceeds DNS lookup limit",
                f"SPF mechanisms require {spf['lookup_count']} DNS lookups (>10).",
                spf.get("raw"),
                "Medium", "Receivers may PermError, breaking SPF entirely.",
                "Flatten includes or remove unused mechanisms.",
                "TXT", "High", "Email Security",
            ))
        if spf.get("recursive_depth_exceeded"):
            f.append(_finding(
                "SPF include recursion too deep",
                "SPF include chain exceeds safe recursion depth.",
                spf.get("raw"),
                "Medium", "Could loop or exceed lookup limits.",
                "Flatten the include chain.",
                "TXT", "Medium", "Email Security",
            ))
        if spf.get("void_lookups", 0) > 2:
            f.append(_finding(
                "SPF has multiple void lookups",
                f"{spf['void_lookups']} include targets returned no records.",
                spf.get("raw"),
                "Low", "Void lookups count against the SPF lookup limit.",
                "Remove or fix dead includes.",
                "TXT", "Medium", "Email Security",
            ))
        for issue in spf.get("syntax_issues", []):
            f.append(_finding(
                "SPF syntax issue",
                issue, spf.get("raw"), "Low",
                "Malformed SPF may be ignored.",
                "Correct SPF syntax per RFC 7208.",
                "TXT", "Medium", "Email Security",
            ))

    # ---------- DMARC ----------
    dmarc = email.get("dmarc", {}) or {}
    if not dmarc.get("present"):
        f.append(_finding(
            "Missing DMARC record",
            "No DMARC record at _dmarc.<domain>.",
            "TXT _dmarc query returned no v=DMARC1.",
            "High", "No policy for handling SPF/DKIM failures.",
            "Publish DMARC with p=quarantine or p=reject and rua reporting.",
            "TXT", "High", "Email Security",
        ))
    else:
        pol = dmarc.get("policy")
        if pol == "none":
            f.append(_finding(
                "DMARC policy is p=none",
                "DMARC is in monitoring-only mode.",
                dmarc.get("raw"),
                "Medium", "Spoofed mail is not rejected or quarantined.",
                "Move to p=quarantine then p=reject.",
                "TXT", "High", "Email Security",
            ))
        elif pol not in ("quarantine", "reject"):
            f.append(_finding(
                "DMARC policy is weak or unspecified",
                f"DMARC p={pol!r} does not enforce.",
                dmarc.get("raw"),
                "Medium", "Weak sender policy.",
                "Use p=quarantine or p=reject.",
                "TXT", "High", "Email Security",
            ))
        if not dmarc.get("has_rua"):
            f.append(_finding(
                "DMARC has no rua reporting address",
                "Aggregate reporting is not configured.",
                dmarc.get("raw"),
                "Low", "Limited visibility into spoofing attempts.",
                "Add rua=mailto:dmarc-reports@yourdomain.",
                "TXT", "High", "Email Security",
            ))
        for issue in dmarc.get("syntax_issues", []):
            f.append(_finding(
                "DMARC syntax issue", issue, dmarc.get("raw"), "Low",
                "Malformed DMARC may be ignored.",
                "Correct DMARC syntax per RFC 7489.",
                "TXT", "Medium", "Email Security",
            ))

    # ---------- DKIM ----------
    dkim = email.get("dkim", {}) or {}
    for entry in dkim.get("found", []):
        parsed = entry.get("parsed", {})
        if parsed.get("revoked"):
            f.append(_finding(
                f"DKIM selector '{entry['selector']}' is revoked",
                "DKIM record exists but p= is empty.",
                entry.get("record", ""), "Low",
                "This selector cannot sign mail.",
                "Publish a valid key or remove the selector record.",
                "TXT", "High", "Email Security",
            ))
        if parsed.get("malformed"):
            f.append(_finding(
                f"DKIM selector '{entry['selector']}' is malformed",
                "DKIM record has no p= tag.",
                entry.get("record", ""), "Medium",
                "Receivers will treat signatures as invalid.",
                "Fix the DKIM record.",
                "TXT", "High", "Email Security",
            ))

    # ---------- BIMI / MTA-STS / TLS-RPT ----------
    if not (email.get("mta_sts", {}) or {}).get("txt_present"):
        f.append(_finding(
            "MTA-STS not configured",
            "No MTA-STS TXT record was found at _mta-sts.<domain>.",
            "TXT _mta-sts query returned nothing.",
            "Low", "Opportunistic SMTP TLS downgrade attacks are not mitigated.",
            "Publish MTA-STS TXT + HTTPS policy for enforced SMTP TLS.",
            "TXT", "High", "Email Security",
        ))
    if not (email.get("tls_rpt", {}) or {}).get("present"):
        f.append(_finding(
            "TLS-RPT not configured",
            "No TLS-RPT TXT record was found at _smtp._tls.<domain>.",
            "TXT _smtp._tls query returned nothing.",
            "Informational", "No SMTP TLS reporting visibility.",
            "Publish a TLS-RPT record to receive TLS failure reports.",
            "TXT", "High", "Email Security",
        ))
    if not (email.get("bimi", {}) or {}).get("present"):
        f.append(_finding(
            "BIMI not configured",
            "No BIMI record at default._bimi.<domain> (optional).",
            "TXT default._bimi query returned nothing.",
            "Informational", "No verified brand indicator in mail clients.",
            "Publish BIMI once DMARC is enforced.",
            "TXT", "High", "Email Security",
        ))

    # ---------- DNSSEC ----------
    verdict = dnssec.get("validated")
    if verdict == "unsigned":
        f.append(_finding(
            "DNSSEC not enabled",
            "No DNSKEY/DS records were found; answers are not cryptographically protected.",
            "No DNSKEY at apex, no DS at parent.",
            "Medium", "Vulnerable to cache poisoning.",
            "Enable DNSSEC at the registrar and publish DS at the parent.",
            "DNSKEY/DS", "High", "DNSSEC",
        ))
    elif verdict == "broken (DS present, no DNSKEY)":
        f.append(_finding(
            "Broken DNSSEC chain",
            "DS exists at the parent but no DNSKEY is published at the apex.",
            "DS without matching DNSKEY.",
            "High", "Validating resolvers return SERVFAIL for all records.",
            "Restore DNSKEY records or remove the DS at the parent.",
            "DS/DNSKEY", "High", "DNSSEC",
        ))
    elif verdict == "invalid":
        f.append(_finding(
            "DNSSEC chain is invalid",
            "Cryptographic validation of the apex RRset failed.",
            "dns.dnssec.validate raised for the A RRset.",
            "High", "Validating resolvers will reject this zone.",
            "Re-sign the zone or repair the DS chain.",
            "RRSIG", "High", "DNSSEC",
        ))
    for issue in dnssec.get("signature_issues", []):
        f.append(_finding(
            "DNSSEC signature issue", issue, issue, "High",
            "Invalid signatures break validation.",
            "Re-sign the zone promptly.",
            "RRSIG", "Medium", "DNSSEC",
        ))

    # ---------- Records integrity ----------
    ns = (core.get("records") or {}).get("NS") or []
    if not ns:
        f.append(_finding(
            "No NS records at apex",
            "The apex does not advertise NS records.",
            "NS query returned nothing.",
            "High", "Zone delegation is broken.",
            "Publish at least two NS records.",
            "NS", "High", "DNS",
        ))
    elif len(ns) == 1:
        f.append(_finding(
            "Single NS record",
            "Only one nameserver is advertised.",
            ns[0], "Medium", "Single point of failure.",
            "Publish at least two nameservers.",
            "NS", "High", "DNS",
        ))

    mx = (core.get("records") or {}).get("MX") or []
    spf_present = spf.get("present", False)
    dmarc_present = dmarc.get("present", False)
    email_applicable = spf_present or dmarc_present or bool(mx)
    if not mx and email_applicable:
        f.append(_finding(
            "No MX records but email policy present",
            "SPF/DMARC suggest email use, but no MX records exist.",
            "MX query returned nothing.",
            "Medium", "Misconfiguration — mail may not be received.",
            "Publish MX records or remove email policy if unused.",
            "MX", "High", "DNS",
        ))
    elif len(mx) == 1:
        f.append(_finding(
            "Single MX record",
            "Only one mail exchanger is configured.",
            mx[0], "Low", "No mail failover.",
            "Configure a backup MX.",
            "MX", "High", "DNS",
        ))

    caa = (core.get("records") or {}).get("CAA") or []
    if not caa:
        f.append(_finding(
            "No CAA records",
            "CAA restricts which CAs may issue certificates for this domain.",
            "CAA query returned nothing.",
            "Low", "Any CA can issue a certificate.",
            "Publish CAA records listing your approved CA(s).",
            "CAA", "High", "DNS",
        ))

    # ---------- Dangling CNAME ----------
    dc = results.get("dangling_cname") or {}
    if dc.get("dangling"):
        f.append(_finding(
            "Dangling CNAME",
            f"CNAME chain ends at a target that does not resolve: {dc.get('final_target')}",
            " → ".join(f"{h['from']}→{h['to']}" for h in dc.get("chain", [])),
            "High",
            "Subdomain takeover possible if the target can be claimed.",
            "Remove or repoint the CNAME; audit DNS records.",
            "CNAME", "Medium", "DNS",
        ))

    # ---------- Covert channel indicators ----------
    for indicator in (covert.get("indicators") or [])[:3]:
        f.append(_finding(
            "Covert-channel indicator", indicator, indicator,
            "Informational",
            "Requires manual investigation; not a confirmed vulnerability.",
            "Review DNS logs for the involved record; baseline traffic.",
            "TXT/NS", "Low", "Covert Channel",
        ))

    # ---------- Deceptive-domain indicators ----------
    for ind in (deceptive.get("indicators") or []):
        f.append(_finding(
            "Deceptive-domain indicator", ind, ind, "Informational",
            "Informational — not a confirmed finding.",
            "Manually verify ownership and branding.",
            "", "Low", "Deceptive Domain",
        ))

    # Deduplicate
    seen, uniq = set(), []
    for finding in f:
        k = _dedupe_key(finding)
        if k in seen:
            continue
        seen.add(k)
        uniq.append(finding)

    # Order by severity
    rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    uniq.sort(key=lambda x: (rank.get(x["severity"], 99), x["title"]))
    return uniq


def score(findings: list[dict]) -> dict:
    base = 100
    penalty = 0.0
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        sev = f["severity"]
        counts[sev] = counts.get(sev, 0) + 1
        if sev in SEVERITY_WEIGHTS and f.get("applicable", True):
            w = SEVERITY_WEIGHTS[sev] * CONFIDENCE_WEIGHT.get(
                f.get("confidence", "High"), 1.0
            )
            penalty += w

    final = max(0, min(100, int(round(base - penalty))))
    grade = ("A" if final >= 90 else "B" if final >= 80 else "C" if final >= 70
             else "D" if final >= 60 else "E" if final >= 50 else "F")
    return {
        "score": final,
        "grade": grade,
        "counts": counts,
        "penalty": round(penalty, 1),
        "methodology": (
            "Score = 100 − Σ(severity_weight × confidence_weight). Weights: "
            f"Critical={SEVERITY_WEIGHTS['Critical']}, "
            f"High={SEVERITY_WEIGHTS['High']}, "
            f"Medium={SEVERITY_WEIGHTS['Medium']}, "
            f"Low={SEVERITY_WEIGHTS['Low']}. "
            "Informational findings do not affect the score. "
            "Confidence multipliers: High=1.0, Medium=0.7, Low=0.4. "
            "Result clamped to 0–100."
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