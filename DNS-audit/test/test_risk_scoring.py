from modules.risk_scoring import build_findings, score

def _empty_dns():
    return {
        "email": {
            "spf": {"present": False}, "dmarc": {"present": False},
            "dkim": {"found": []}, "bimi": {}, "mta_sts": {}, "tls_rpt": {},
        },
        "dns_core": {"records": {"MX": [], "NS": ["ns1"], "CAA": ["ca"]},
                     "statuses": {"TXT": {"status": "ok"},
                                  "MX": {"status": "empty"}}},
        "dnssec": {"validated": "unsigned", "signature_issues": []},
        "covert": {}, "deceptive": {}, "dangling_cname": {},
    }

def test_no_email_no_confirmed_spf_finding():
    findings = build_findings(_empty_dns())
    titles = [f["title"] for f in findings]
    assert "Missing SPF record" not in titles

def test_email_in_use_confirms_spf_finding():
    results = _empty_dns()
    results["dns_core"]["records"]["MX"] = ["10 mail.example.com."]
    results["dns_core"]["statuses"]["MX"]["status"] = "ok"
    findings = build_findings(results)
    titles = [f["title"] for f in findings]
    assert "Missing SPF record" in titles

def test_scoring_excludes_inconclusive():
    findings = [{
        "severity": "High", "confidence": "High", "applicable": True,
        "status": "inconclusive", "category": "X", "title": "T", "record": "",
    }]
    assert score(findings)["score"] == 100

def test_scoring_excludes_non_applicable():
    findings = [{
        "severity": "High", "confidence": "High", "applicable": False,
        "status": "confirmed", "category": "X", "title": "T", "record": "",
    }]
    assert score(findings)["score"] == 100