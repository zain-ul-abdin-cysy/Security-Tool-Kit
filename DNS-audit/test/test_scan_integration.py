"""Integration test: run_scan end-to-end with a fully mocked DNS resolver."""

from unittest.mock import patch

import pytest

from utils.helpers import DnsResult


def _make_query_ex_mock(domain: str):
    """Very small fake resolver: well-known subdomains resolve, rest empty."""
    def _q(host: str, rtype: str, resolver=None, **kw):
        rtype = rtype.upper()
        if host == domain:
            if rtype == "A":
                return DnsResult(host, rtype, "ok", ["192.0.2.1"])
            if rtype == "AAAA":
                return DnsResult(host, rtype, "ok", ["2001:db8::1"])
            if rtype == "NS":
                return DnsResult(host, rtype, "ok",
                                 ["ns1.example.net.", "ns2.example.net."])
            if rtype == "MX":
                return DnsResult(host, rtype, "ok",
                                 ["10 mail.example.com."])
            if rtype == "TXT":
                return DnsResult(host, rtype, "ok", [
                    '"v=spf1 include:_spf.example.com -all"',
                    '"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"',
                ])
            if rtype == "CAA":
                return DnsResult(host, rtype, "ok",
                                 ['0 issue "letsencrypt.org"'])
            if rtype == "SOA":
                return DnsResult(host, rtype, "ok", [
                    "ns1.example.net. hostmaster.example.net. "
                    "1 7200 3600 1209600 3600"
                ])
            if rtype == "DNSKEY":
                return DnsResult(host, rtype, "empty")
            if rtype == "DS":
                return DnsResult(host, rtype, "empty")
            return DnsResult(host, rtype, "empty")
        if host == "_dmarc.example.com" and rtype == "TXT":
            return DnsResult(host, rtype, "ok",
                             ['"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"'])
        if host == "_spf.example.com" and rtype == "TXT":
            return DnsResult(host, rtype, "ok", ['"v=spf1 -all"'])
        if host == "ns1.example.net" and rtype == "A":
            return DnsResult(host, rtype, "ok", ["198.51.100.1"])
        if host == "ns2.example.net" and rtype == "A":
            return DnsResult(host, rtype, "ok", ["198.51.100.2"])
        if host == "mail.example.com" and rtype == "A":
            return DnsResult(host, rtype, "ok", ["192.0.2.10"])
        return DnsResult(host, rtype, "empty")
    return _q


def test_run_scan_completes_and_produces_findings():
    from main import run_scan

    domain = "example.com"
    with patch("modules.dns_records.query_ex",
               side_effect=_make_query_ex_mock(domain)), \
         patch("modules.email_security.query_ex",
               side_effect=_make_query_ex_mock(domain)), \
         patch("modules.dnssec.query_ex",
               side_effect=_make_query_ex_mock(domain)), \
         patch("modules.specialized_dns.query_ex",
               side_effect=_make_query_ex_mock(domain)), \
         patch("modules.covert_channel.query_ex",
               side_effect=_make_query_ex_mock(domain)), \
         patch("modules.infrastructure.query_ex",
               side_effect=_make_query_ex_mock(domain)), \
         patch("main.make_resolver") as mk:
        mk.return_value.nameservers = ["127.0.0.1"]
        results = run_scan(domain)

    # Structural assertions
    assert results["meta"]["target"] == domain
    assert "findings" in results
    assert "scoring" in results
    assert "coverage" in results
    assert results["scoring"]["score"] <= 100
    # Every finding conforms to schema v2.1
    required = {
        "schema_version", "id", "title", "description", "severity",
        "confidence", "affected_domain", "evidence", "detection_method",
        "timestamp", "reproduction", "remediation", "limitations",
        "status",
    }
    for f in results["findings"]:
        missing = required - set(f.keys())
        assert not missing, f"Finding missing fields: {missing}"
        assert f["schema_version"] == "2.1"


def test_run_scan_module_crash_is_isolated():
    """A single module raising must not abort the whole scan."""
    from main import run_scan

    domain = "example.com"
    with patch("modules.dns_records.enumerate_core",
               side_effect=RuntimeError("boom")), \
         patch("modules.email_security.assess", return_value={}), \
         patch("modules.dnssec.assess", return_value={"validated": "unsigned"}), \
         patch("modules.specialized_dns.assess", return_value={"records": {}}), \
         patch("modules.dns_records.detect_dangling_cname", return_value={}), \
         patch("modules.covert_channel.assess", return_value={}), \
         patch("modules.deceptive_domains.assess", return_value={}), \
         patch("modules.infrastructure.assess", return_value={}), \
         patch("main.make_resolver") as mk:
        mk.return_value.nameservers = ["127.0.0.1"]
        results = run_scan(domain)

    assert "dns_core" in results
    assert "error" in results["dns_core"]
    assert "dns_core" in results["coverage"]["modules_failed"]