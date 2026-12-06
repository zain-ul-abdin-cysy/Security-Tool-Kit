"""Report generation tests."""

import json
import os
import tempfile

from main import render_html_report, render_json_report, _json_safe


def _minimal_results():
    return {
        "meta": {
            "target": "example.com", "scan_id": "deadbeef",
            "started_at": "2026-01-01 00:00:00 UTC",
            "finished_at": "2026-01-01 00:00:05 UTC",
            "elapsed_seconds": 5.0, "tool_version": "2.0",
            "resolvers": ["127.0.0.1"],
        },
        "dns_core": {
            "records": {"A": ["1.2.3.4"], "MX": [], "NS": ["ns1"],
                        "TXT": [], "CAA": []},
            "statuses": {
                "A":  {"values": ["1.2.3.4"], "parsed": [], "ttl": 300,
                       "status": "ok", "rcode": "NOERROR",
                       "error": None, "elapsed_ms": 12.0},
                "PTR": {"values": [], "parsed": [], "ttl": None,
                        "status": "skipped", "rcode": None,
                        "error": None, "elapsed_ms": 0.0},
            },
            "soa_summary": None,
        },
        "email": {"spf": {"present": False}, "dmarc": {"present": False},
                  "dkim": {"found": [], "conclusive": False, "note": "n/a"},
                  "bimi": {}, "mta_sts": {}, "tls_rpt": {}},
        "dnssec": {"validated": "unsigned", "dnskey": [], "ds": [],
                   "key_tag_match": None, "rrsig_present": False,
                   "nsec": False, "nsec3": False, "notes": []},
        "specialized": {"records": {}, "record_status": {},
                        "srv_services": {}, "srv_summary": {}},
        "covert": {"indicators": [], "note": ""},
        "deceptive": {"indicators": [], "note": ""},
        "findings": [{
            "schema_version": "2.1",
            "id": "email-aabbccddeeff",
            "title": "Missing SPF record",
            "description": "No SPF.",
            "severity": "High",
            "confidence": "High",
            "affected_domain": "example.com",
            "evidence": "no v=spf1",
            "detection_method": "TXT query",
            "timestamp": "2026-01-01T00:00:00Z",
            "reproduction": "run main.py",
            "remediation": "publish SPF",
            "limitations": "DNS-only",
            "record": "TXT",
            "risk": "Spoofing",
            "category": "Email Security",
            "applicable": True,
            "applicability": "applicable",
            "status": "confirmed",
            "rationale": "MX present",
        }],
        "scoring": {"score": 88, "grade": "B",
                    "counts": {"High": 1, "Critical": 0, "Medium": 0,
                               "Low": 0, "Informational": 0},
                    "status_counts": {"confirmed": 1, "potential": 0,
                                      "informational": 0, "inconclusive": 0},
                    "methodology": "test"},
        "remediation": [{"severity": "High", "action": "publish SPF",
                         "finding_id": "email-aabbccddeeff"}],
        "coverage": {"dns_queries_used": 4, "modules_completed": [],
                     "modules_failed": [], "checks_skipped": []},
    }


def test_html_report_renders():
    results = _minimal_results()
    with tempfile.TemporaryDirectory() as tmp:
        path = render_html_report(results, tmp)
        assert os.path.exists(path)
        html = open(path, encoding="utf-8").read()
        assert "example.com" in html
        assert "Missing SPF record" in html
        assert "email-aabbccddeeff" in html


def test_json_report_renders_and_parses():
    results = _minimal_results()
    with tempfile.TemporaryDirectory() as tmp:
        path = render_json_report(results, tmp)
        data = json.load(open(path, encoding="utf-8"))
        assert data["meta"]["target"] == "example.com"
        assert data["findings"][0]["id"] == "email-aabbccddeeff"


def test_json_safe_handles_objects():
    class Weird:
        def __str__(self):
            return "weird-string"
    out = _json_safe({"x": Weird(), "y": [1, 2]})
    assert out == {"x": "weird-string", "y": [1, 2]}