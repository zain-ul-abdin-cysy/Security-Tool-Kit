from unittest.mock import patch
from modules import subdomain_enum
from utils.helpers import DnsResult


def test_subdomain_wildcard_detected(monkeypatch):
    def q(h, t, r=None, **kw):
        if h.startswith("nx-"):
            return DnsResult(h, t, "ok", ["1.2.3.4"]) # Always resolves
        return DnsResult(h, t, "empty")
    
    with patch("modules.subdomain_enum.query_ex", side_effect=q):
        out = subdomain_enum.enumerate_subdomains("example.com", wordlist_path="dummy", max_queries=2)
        assert out["wildcard_detected"] is True
        # 3 wildcard probes = 3 queries
        assert out["queries_made"] >= 3


def test_subdomain_valid_resolution_no_wildcard():
    def q(h, t, r=None, **kw):
        if h == "www.example.com" and t == "A":
            return DnsResult(h, t, "ok", ["1.2.3.4"])
        if h.startswith("nx-"):
            return DnsResult(h, t, "nxdomain")
        return DnsResult(h, t, "empty")

    with patch("modules.subdomain_enum.query_ex", side_effect=q), \
         patch("modules.subdomain_enum._load_wordlist", return_value=["www"]):
        out = subdomain_enum.enumerate_subdomains("example.com")
        assert out["wildcard_detected"] is False
        assert len(out["subdomains"]) == 1
        assert out["subdomains"][0]["subdomain"] == "www.example.com"
        assert out["confirmed_count"] == 1
        assert out["wildcard_candidate_count"] == 0


def test_subdomain_wildcard_candidate_filtered():
    """If the subdomain resolves ONLY to wildcard IPs, it should be flagged."""
    def q(h, t, r=None, **kw):
        if h.startswith("nx-") and t == "A":
            return DnsResult(h, t, "ok", ["1.2.3.4"])
        if h == "www.example.com" and t == "A":
            return DnsResult(h, t, "ok", ["1.2.3.4"]) # Matches wildcard
        if h == "real.example.com" and t == "A":
            return DnsResult(h, t, "ok", ["5.6.7.8"]) # Distinct IP
        return DnsResult(h, t, "empty")

    with patch("modules.subdomain_enum.query_ex", side_effect=q), \
         patch("modules.subdomain_enum._load_wordlist", return_value=["www", "real"]):
        out = subdomain_enum.enumerate_subdomains("example.com")
        
        assert out["wildcard_detected"] is True
        
        www_rec = next(r for r in out["subdomains"] if r["subdomain"] == "www.example.com")
        real_rec = next(r for r in out["subdomains"] if r["subdomain"] == "real.example.com")
        
        assert www_rec["is_wildcard_candidate"] is True
        assert real_rec["is_wildcard_candidate"] is False
        
        assert out["confirmed_count"] == 1
        assert out["wildcard_candidate_count"] == 1