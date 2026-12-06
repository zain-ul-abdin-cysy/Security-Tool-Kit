from unittest.mock import patch, MagicMock
import pytest

from modules import subdomain_enum, zone_transfer, infrastructure
from utils.helpers import DnsResult


def test_subdomain_wildcard_detected(monkeypatch):
    def q(h, t, r=None, **kw):
        if h.startswith("nx-"):
            return DnsResult(h, t, "ok", ["1.2.3.4"]) # Always resolves
        return DnsResult(h, t, "empty")
    
    with patch("modules.subdomain_enum.query_ex", side_effect=q):
        out = subdomain_enum.enumerate_subdomains("example.com", wordlist_path="dummy", max_queries=2)
        assert out["wildcard_detected"] is True

def test_subdomain_valid_resolution():
    def q(h, t, r=None, **kw):
        if h == "www.example.com" and t == "A":
            return DnsResult(h, t, "ok", ["1.2.3.4"])
        if h == "nx-1234.example.com": # Wildcard probe fails
            return DnsResult(h, t, "nxdomain")
        return DnsResult(h, t, "empty")

    with patch("modules.subdomain_enum.query_ex", side_effect=q), \
         patch("modules.subdomain_enum._load_wordlist", return_value=["www"]):
        out = subdomain_enum.enumerate_subdomains("example.com")
        assert out["wildcard_detected"] is False
        assert len(out["subdomains"]) == 1
        assert out["subdomains"][0]["subdomain"] == "www.example.com"

def test_axfr_refused(monkeypatch):
    def q(h, t, r=None, **kw):
        if t == "NS":
            return DnsResult(h, t, "ok", ["ns1.example.com."])
        if h == "ns1.example.com" and t == "A":
            return DnsResult(h, t, "ok", ["1.2.3.4"])
        return DnsResult(h, t, "empty")

    # Mock dns.query.xfr to raise FormError (Refused)
    import dns.exception
    monkeypatch.setattr("dns.query.xfr", MagicMock(side_effect=dns.exception.FormError))

    with patch("modules.zone_transfer.query_ex", side_effect=q):
        out = zone_transfer.test_axfr("example.com")
        assert out["status"] == "secure"
        assert out["transfers"][0]["status"] == "refused"