"""Risk engine: convert DNS assessment results into standardized findings."""

import hashlib
import uuid
from datetime import datetime, timezone

from config import SEVERITY_WEIGHTS, SEVERITY_ORDER, CONFIDENCE_WEIGHT

SCHEMA_VERSION = "2.1"

# Status buckets — downstream consumers can filter on these
STATUS_CONFIRMED = "confirmed"
STATUS_POTENTIAL = "potential"
STATUS_INFORMATIONAL = "informational"
STATUS_INCONCLUSIVE = "inconclusive"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _finding_id(category: str, title: str, record: str) -> str:
    digest = hashlib.sha1(
        f"{category}|{title}|{record}".encode()
    ).hexdigest()[:12]
    return f"{category.lower().replace(' ', '-')}-{digest}"


def _finding(
    title, description, evidence, severity, risk, remediation,
    record, *, category="DNS", confidence="High",
    affected_domain="", detection_method="",
    reproduction="", limitations="",
    applicable=True, applicability="applicable",
    status=STATUS_CONFIRMED, rationale="",
):
    finding_id = _finding_id(category, title, record)
    return {
        # --- Required by schema v2.1 ---
        "schema_version": SCHEMA_VERSION,
        "id": finding_id,
        "title": title,
        "description": description,
        "severity": severity,
        "confidence": confidence,
        "affected_domain": affected_domain,
        "evidence": evidence or "",
        "detection_method": detection_method or f"{category} assessment",
        "timestamp": _now(),
        "reproduction": reproduction or (
            "Run `python main.py -t <domain>` and inspect the JSON report "
            "under results.findings for this finding id."
        ),
        "remediation": remediation,
        "limitations": limitations or (
            "DNS-only assessment; behaviour on live systems may differ."
        ),
        # --- Extended metadata ---
        "record": record or "",
        "risk": risk,
        "category": category,
        "applicable": applicable,
        "applicability": applicability,
        "status": status,
        "rationale": rationale,
    }


def _dedupe_key(f: dict) -> str:
    return f["id"]


def _email_applicability(core: dict, email: dict) -> str:
    mx = ((core.get("records") or {}).get("MX")) or []
    spf = bool((email.get("spf") or {}).get("present"))
    dmarc = bool((email.get("dmarc") or {}).get("present"))
    if mx or spf or dmarc:
        return "applicable"
    txt_status = ((core.get("statuses") or {}).get("TXT") or {}).get("status")
    mx_status = ((core.get("statuses") or {}).get("MX") or {}).get("status")
    if txt_status == "ok" and mx_status in ("empty", "ok"):
        return "not_applicable"
    return "unknown"


def build_findings(results: dict) -> list[dict]:
    f: list[dict] = []
    target = (results.get("meta") or {}).get("target", "")
    email = results.get("email", {}) or {}
    dnssec = results.get("dnssec", {}) or {}
    core = results.get("dns_core", {}) or {}
    covert = results.get("covert", {}) or {}
    deceptive = results.get("deceptive", {}) or {}

    email_app = _email_applicability(core, email)

    # ---------- SPF ----------
    spf = email.get("spf", {}) or {}
    if not spf.get("present"):
        if email_app == "applicable":
            f.append(_finding(
                "Missing SPF record",
                "No SPF (v=spf1) TXT record was found; any sender may spoof this domain.",
                f"v=spf1 lookup at {target}: no record. TXT status="
                f"{((core.get('statuses') or {}).get('TXT') or {}).get('status')}",
                "High", "Receivers cannot verify sender authorization.",
                "Publish an SPF record ending with -all once all senders are enumerated.",
                "TXT", category="Email Security", confidence="High",
                affected_domain=target,
                detection_method="TXT record query at apex for v=spf1 prefix",
                status=STATUS_CONFIRMED, applicability=email_app,
                rationale="MX/DMARC/SPF evidence indicates email is in use.",
            ))
        elif email_app == "unknown":
            f.append(_finding(
                "SPF record not found (email usage unconfirmed)",
                "No SPF record found, but email usage could not be confirmed.",
                "No v=spf1 TXT; MX status indeterminate.",
                "Low", "If email is in use, spoofing protection is absent.",
                "Confirm email usage; publish SPF if applicable.",
                "TXT", category="Email Security", confidence="Low",
                affected_domain=target,
                detection_method="TXT+MX query; applicability heuristic",
                applicable=False, applicability="unknown",
                status=STATUS_INCONCLUSIVE,
                rationale="No MX, SPF, or DMARC signal.",
            ))
    else:
        pol = spf.get("policy")
        if pol == "+all":
            f.append(_finding(
                "SPF policy is +all",
                "SPF '+all' authorizes any host to send mail for this domain.",
                spf.get("raw") or "",
                "Critical", "Complete spoofing is possible.",
                "Replace '+all' with '-all' after enumerating legitimate senders.",
                "TXT", category="Email Security",
                affected_domain=target,
                detection_method="SPF tokenizer + qualifier analysis",
            ))
        elif pol == "?all":
            f.append(_finding(
                "SPF policy is neutral (?all)",
                "SPF '?all' provides no enforcement.",
                spf.get("raw") or "",
                "Medium", "Spoofing detection is not enforced.",
                "Use '-all' once the sender list is finalized.",
                "TXT", category="Email Security",
                affected_domain=target,
                detection_method="SPF tokenizer + qualifier analysis",
            ))
        elif pol == "~all":
            f.append(_finding(
                "SPF policy is soft-fail (~all)",
                "~all marks unauthorized mail as suspicious but does not reject it.",
                spf.get("raw") or "",
                "Low", "Some receivers will still accept spoofed mail.",
                "Consider '-all' once confident in the sender list.",
                "TXT", category="Email Security",
                affected_domain=target,
                detection_method="SPF tokenizer + qualifier analysis",
            ))
        if spf.get("multiple"):
            f.append(_finding(
                "Multiple SPF records",
                "More than one v=spf1 record exists; per RFC 7208 this is invalid.",
                spf.get("raw") or "",
                "Medium", "Receivers may treat SPF as PermError.",
                "Consolidate to a single SPF record.",
                "TXT", category="Email Security",
                affected_domain=target,
                detection_method="Count of v=spf1 TXT records at apex",
            ))
        if spf.get("lookup_limit_exceeded") or spf.get("lookup_count", 0) > 10:
            f.append(_finding(
                "SPF exceeds DNS lookup limit",
                f"SPF mechanisms require {spf['lookup_count']} DNS lookups (>10).",
                spf.get("raw") or "",
                "Medium", "Receivers may PermError, breaking SPF entirely.",
                "Flatten includes or remove unused mechanisms.",
                "TXT", category="Email Security",
                affected_domain=target,
                detection_method="Recursive SPF term counting",
            ))
        if spf.get("recursive_depth_exceeded"):
            f.append(_finding(
                "SPF include recursion too deep",
                "SPF include chain exceeds safe recursion depth.",
                spf.get("raw") or "",
                "Medium", "Could loop or exceed lookup limits.",
                "Flatten the include chain.",
                "TXT", category="Email Security",
                affected_domain=target,
                detection_method="Recursive SPF include walker",
            ))
        if spf.get("void_lookups", 0) > 2:
            f.append(_finding(
                "SPF has multiple void lookups",
                f"{spf['void_lookups']} include targets returned no records.",
                spf.get("raw") or "",
                "Low", "Void lookups count against the SPF lookup limit.",
                "Remove or fix dead includes.",
                "TXT", category="Email Security",
                affected_domain=target,
                detection_method="Recursive SPF include walker",
            ))
        for issue in spf.get("syntax_issues", []):
            f.append(_finding(
                "SPF syntax issue", issue, spf.get("raw") or "", "Low",
                "Malformed SPF may be ignored.",
                "Correct SPF syntax per RFC 7208.",
                "TXT", category="Email Security", confidence="Medium",
                affected_domain=target,
                detection_method="SPF term parser",
            ))

    # ---------- DMARC ----------
    dmarc = email.get("dmarc", {}) or {}
    if not dmarc.get("present"):
        if email_app == "applicable":
            f.append(_finding(
                "Missing DMARC record",
                "No DMARC record at _dmarc.<domain>.",
                "TXT _dmarc.<domain> returned no v=DMARC1.",
                "High", "No policy for handling SPF/DKIM failures.",
                "Publish DMARC with p=quarantine or p=reject and rua reporting.",
                "TXT", category="Email Security",
                affected_domain=target,
                detection_method="TXT query at _dmarc.<domain>",
                status=STATUS_CONFIRMED, applicability=email_app,
            ))
        elif email_app == "unknown":
            f.append(_finding(
                "DMARC record not found (email usage unconfirmed)",
                "No DMARC record, but email usage could not be confirmed.",
                "No v=DMARC1 TXT at _dmarc.",
                "Low", "If email is in use, DMARC enforcement is absent.",
                "Confirm email usage; publish DMARC if applicable.",
                "TXT", category="Email Security", confidence="Low",
                affected_domain=target,
                detection_method="TXT query at _dmarc.<domain>",
                applicable=False, applicability="unknown",
                status=STATUS_INCONCLUSIVE,
            ))
    else:
        pol = dmarc.get("policy")
        if pol == "none":
            f.append(_finding(
                "DMARC policy is p=none",
                "DMARC is in monitoring-only mode.",
                dmarc.get("raw") or "",
                "Medium", "Spoofed mail is not rejected or quarantined.",
                "Move to p=quarantine then p=reject.",
                "TXT", category="Email Security",
                affected_domain=target,
                detection_method="DMARC tag parser",
            ))
        elif pol not in ("quarantine", "reject"):
            f.append(_finding(
                "DMARC policy is weak or unspecified",
                f"DMARC p={pol!r} does not enforce.",
                dmarc.get("raw") or "",
                "Medium", "Weak sender policy.",
                "Use p=quarantine or p=reject.",
                "TXT", category="Email Security",
                affected_domain=target,
                detection_method="DMARC tag parser",
            ))
        if not dmarc.get("has_rua"):
            f.append(_finding(
                "DMARC has no rua reporting address",
                "Aggregate reporting is not configured.",
                dmarc.get("raw") or "",
                "Low", "Limited visibility into spoofing attempts.",
                "Add rua=mailto:dmarc-reports@yourdomain.",
                "TXT", category="Email Security",
                affected_domain=target,
                detection_method="DMARC tag parser",
            ))
        for issue in dmarc.get("syntax_issues", []):
            f.append(_finding(
                "DMARC syntax issue", issue, dmarc.get("raw") or "", "Low",
                "Malformed DMARC may be ignored.",
                "Correct DMARC syntax per RFC 7489.",
                "TXT", category="Email Security", confidence="Medium",
                affected_domain=target,
                detection_method="DMARC tag parser",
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
                "TXT", category="Email Security",
                affected_domain=target,
                detection_method=f"TXT query at {entry['selector']}._domainkey",
            ))
        if parsed.get("malformed"):
            f.append(_finding(
                f"DKIM selector '{entry['selector']}' is malformed",
                "DKIM record has no p= tag.",
                entry.get("record", ""), "Medium",
                "Receivers will treat signatures as invalid.",
                "Fix the DKIM record.",
                "TXT", category="Email Security",
                affected_domain=target,
                detection_method=f"TXT query at {entry['selector']}._domainkey",
            ))

    # ---------- BIMI / MTA-STS / TLS-RPT ----------
    if email_app == "applicable":
        if not (email.get("mta_sts", {}) or {}).get("txt_present"):
            f.append(_finding(
                "MTA-STS not configured",
                "No MTA-STS TXT record was found at _mta-sts.<domain>.",
                "TXT _mta-sts.<domain> returned nothing.",
                "Low", "Opportunistic SMTP TLS downgrade attacks are not mitigated.",
                "Publish MTA-STS TXT + HTTPS policy for enforced SMTP TLS.",
                "TXT", category="Email Security",
                affected_domain=target,
                detection_method="TXT query at _mta-sts.<domain>",
            ))
        if not (email.get("tls_rpt", {}) or {}).get("present"):
            f.append(_finding(
                "TLS-RPT not configured",
                "No TLS-RPT TXT record was found at _smtp._tls.<domain>.",
                "TXT _smtp._tls.<domain> returned nothing.",
                "Informational", "No SMTP TLS reporting visibility.",
                "Publish a TLS-RPT record to receive TLS failure reports.",
                "TXT", category="Email Security",
                affected_domain=target,
                detection_method="TXT query at _smtp._tls.<domain>",
                status=STATUS_INFORMATIONAL,
            ))
        if not (email.get("bimi", {}) or {}).get("present"):
            f.append(_finding(
                "BIMI not configured",
                "No BIMI record at default._bimi.<domain> (optional).",
                "TXT default._bimi.<domain> returned nothing.",
                "Informational", "No verified brand indicator in mail clients.",
                "Publish BIMI once DMARC is enforced.",
                "TXT", category="Email Security",
                affected_domain=target,
                detection_method="TXT query at default._bimi.<domain>",
                status=STATUS_INFORMATIONAL,
            ))

    # ---------- DNSSEC (severity differentiated by status) ----------
    verdict = dnssec.get("validated")
    delegation = dnssec.get("delegation_status")

    if verdict == "unsigned":
        f.append(_finding(
            "DNSSEC not enabled",
            "No DNSKEY/DS records were found; answers are not cryptographically protected.",
            "No DNSKEY at apex, no DS at parent.",
            "Medium", "Vulnerable to cache poisoning.",
            "Enable DNSSEC at the registrar and publish DS at the parent.",
            "DNSKEY/DS", category="DNSSEC",
            affected_domain=target,
            detection_method="DNSKEY + DS query at apex",
        ))
    elif verdict == "broken (DS present, no DNSKEY)":
        f.append(_finding(
            "Broken DNSSEC chain",
            "DS exists at the parent but no DNSKEY is published at the apex.",
            "DS at parent without matching DNSKEY at apex.",
            "High", "Validating resolvers return SERVFAIL for all records.",
            "Restore DNSKEY records or remove the DS at the parent.",
            "DS/DNSKEY", category="DNSSEC",
            affected_domain=target,
            detection_method="DS query + DNSKEY query comparison",
        ))
    elif verdict == "invalid":
        f.append(_finding(
            "DNSSEC signature validation failed",
            "Cryptographic validation of an apex RRset failed.",
            dnssec.get("signature_failure_reason") or "dns.dnssec.validate raised.",
            "High", "Validating resolvers will reject this zone.",
            "Re-sign the zone or repair the DS chain.",
            "RRSIG", category="DNSSEC",
            affected_domain=target,
            detection_method="dns.dnssec.validate on apex A RRset",
        ))
    for issue in dnssec.get("signature_issues", []):
        # Suppress the duplicate "broken" summary we already reported above
        if verdict == "broken (DS present, no DNSKEY)" and "No DS key tag" in issue:
            continue
        f.append(_finding(
            "DNSSEC signature issue", issue, issue, "High",
            "Invalid signatures break validation.",
            "Re-sign the zone promptly.",
            "RRSIG", category="DNSSEC", confidence="Medium",
            affected_domain=target,
            detection_method="RRSIG + DNSKEY validation",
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
            "NS", affected_domain=target,
            detection_method="NS query at apex",
        ))
    elif len(ns) == 1:
        f.append(_finding(
            "Single NS record",
            "Only one nameserver is advertised.",
            ns[0], "Medium", "Single point of failure.",
            "Publish at least two nameservers.",
            "NS", affected_domain=target,
            detection_method="NS query at apex",
        ))

    mx = (core.get("records") or {}).get("MX") or []
    if not mx and email_app == "applicable":
        f.append(_finding(
            "No MX records but email policy present",
            "SPF/DMARC suggest email use, but no MX records exist.",
            "MX query returned nothing.",
            "Medium", "Misconfiguration — mail may not be received.",
            "Publish MX records or remove email policy if unused.",
            "MX", affected_domain=target,
            detection_method="MX query + email policy presence",
        ))
    elif len(mx) == 1:
        f.append(_finding(
            "Single MX record",
            "Only one mail exchanger is configured.",
            mx[0], "Low", "No mail failover.",
            "Configure a backup MX.",
            "MX", affected_domain=target,
            detection_method="MX query at apex",
            applicability="applicable" if email_app == "applicable" else "unknown",
            status=STATUS_CONFIRMED if email_app == "applicable" else STATUS_INCONCLUSIVE,
        ))

    caa = (core.get("records") or {}).get("CAA") or []
    if not caa:
        f.append(_finding(
            "No CAA records",
            "CAA restricts which CAs may issue certificates for this domain.",
            "CAA query returned nothing.",
            "Low", "Any CA can issue a certificate.",
            "Publish CAA records listing your approved CA(s).",
            "CAA", affected_domain=target,
            detection_method="CAA query at apex",
        ))

    # ---------- Dangling CNAME ----------
    dc = results.get("dangling_cname") or {}
    if dc.get("dangling") and dc.get("status") == "dangling":
        f.append(_finding(
            "Dangling CNAME",
            f"CNAME chain ends at a target that does not resolve: {dc.get('final_target')}",
            " → ".join(f"{h['from']}→{h['to']}" for h in dc.get("chain", [])),
            "High",
            "Subdomain takeover possible if the target can be claimed.",
            "Remove or repoint the CNAME; audit DNS records.",
            "CNAME", confidence="Medium",
            affected_domain=dc.get("final_target") or target,
            detection_method="CNAME chain walk + A/AAAA resolution of final target",
        ))

    # ---------- AXFR ----------
    zt = results.get("zone_transfer") or {}
    if zt.get("status") == "vulnerable":
        sample = []
        for t in zt.get("transfers", []):
            if t.get("status") == "success":
                sample = t.get("sample", [])
                break
        f.append(_finding(
            "Zone transfer (AXFR) permitted",
            "At least one authoritative nameserver allows full zone transfers.",
            "\n".join(sample) or "NS refused to include sample records.",
            "High",
            "Full DNS record disclosure — enables further reconnaissance.",
            "Restrict AXFR to authorized secondary nameservers via ACLs.",
            "AXFR", affected_domain=target,
            detection_method="dns.query.xfr against each authoritative NS",
            limitations="Only tests the apex zone; child zones are not covered.",
        ))

    # ---------- Subdomain wildcard caveat (informational) ----------
    sub = results.get("subdomains") or {}
    if sub.get("wildcard_detected"):
        f.append(_finding(
            "Wildcard DNS active during subdomain enumeration",
            "Subdomain results are noisy because wildcard DNS answers all probes.",
            f"Wildcard answer sample: {sub.get('wildcard_answer')}",
            "Informational",
            "Confirms wildcard config; not a vulnerability by itself.",
            "Verify wildcard intent; review subdomain list manually.",
            "A", category="Reconnaissance",
            affected_domain=target,
            detection_method="Random-label probe (majority vote)",
            status=STATUS_INFORMATIONAL,
            confidence="Medium",
        ))

    # ---------- Covert-channel indicators ----------
    for indicator in (covert.get("indicators") or [])[:3]:
        f.append(_finding(
            "Covert-channel indicator", indicator, indicator,
            "Informational",
            "Requires manual investigation; not a confirmed vulnerability.",
            "Review DNS logs for the involved record; baseline traffic.",
            "TXT/NS", category="Covert Channel",
            confidence="Low", affected_domain=target,
            detection_method="Shannon entropy + label length heuristics",
            applicability="unknown", status=STATUS_INCONCLUSIVE,
        ))

    # ---------- Deceptive-domain indicators ----------
    for ind in (deceptive.get("indicators") or []):
        f.append(_finding(
            "Deceptive-domain indicator", ind, ind, "Informational",
            "Informational — not a confirmed finding.",
            "Manually verify ownership and branding.",
            "", category="Deceptive Domain",
            confidence="Low", affected_domain=target,
            detection_method="Unicode script + confusable char analysis",
            applicability="unknown", status=STATUS_INCONCLUSIVE,
        ))

    # ---------- Deduplicate ----------
    seen, uniq = set(), []
    for finding in f:
        k = _dedupe_key(finding)
        if k in seen:
            continue
        seen.add(k)
        uniq.append(finding)

    rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    uniq.sort(key=lambda x: (rank.get(x["severity"], 99), x["title"]))
    return uniq


def score(findings: list[dict]) -> dict:
    base = 100
    penalty = 0.0
    counts = {s: 0 for s in SEVERITY_ORDER}
    status_counts = {
        STATUS_CONFIRMED: 0, STATUS_POTENTIAL: 0,
        STATUS_INFORMATIONAL: 0, STATUS_INCONCLUSIVE: 0,
    }
    for f in findings:
        sev = f["severity"]
        counts[sev] = counts.get(sev, 0) + 1
        st = f.get("status", STATUS_CONFIRMED)
        status_counts[st] = status_counts.get(st, 0) + 1
        if not f.get("applicable", True):
            continue
        if st == STATUS_INCONCLUSIVE:
            continue
        if st == STATUS_INFORMATIONAL:
            continue
        if sev in SEVERITY_WEIGHTS:
            w = SEVERITY_WEIGHTS[sev] * CONFIDENCE_WEIGHT.get(
                f.get("confidence", "High"), 1.0
            )
            penalty += w

    final = max(0, min(100, int(round(base - penalty))))
    grade = ("A" if final >= 90 else "B" if final >= 80 else "C" if final >= 70
             else "D" if final >= 60 else "E" if final >= 50 else "F")
    return {
        "schema_version": SCHEMA_VERSION,
        "score": final,
        "grade": grade,
        "counts": counts,
        "status_counts": status_counts,
        "penalty": round(penalty, 1),
        "methodology": (
            "Score = 100 − Σ(severity_weight × confidence_weight) for "
            "confirmed or potential findings only. Inconclusive and "
            "informational findings do not affect the score. Weights: "
            f"Critical={SEVERITY_WEIGHTS['Critical']}, "
            f"High={SEVERITY_WEIGHTS['High']}, "
            f"Medium={SEVERITY_WEIGHTS['Medium']}, "
            f"Low={SEVERITY_WEIGHTS['Low']}. "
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
        out.append({
            "severity": f["severity"],
            "action": f["remediation"],
            "finding_id": f["id"],
        })
    rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    out.sort(key=lambda x: rank.get(x["severity"], 99))
    return out