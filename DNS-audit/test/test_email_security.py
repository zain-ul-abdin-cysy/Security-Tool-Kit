from unittest.mock import patch
from modules import email_security
from utils.helpers import DnsResult

def _txt(records):
    return DnsResult(host="x", rtype="TXT", status="ok",
                     records=[f'"{r}"' for r in records])

def _run(mock_map, fn=None, **kwargs):
    def q(h, t, r=None, **kw):
        return mock_map.get((h, t), DnsResult(h, t, "empty"))
    fn = fn or email_security.check_spf
    with patch("modules.email_security.query_ex", side_effect=q):
        return fn("example.com", **kwargs)

def test_spf_valid_hardfail():
    out = _run({("example.com", "TXT"): _txt(["v=spf1 -all"])})
    assert out["present"] and out["policy"] == "-all"
    assert out["lookup_count"] == 0

def test_spf_softfail():
    out = _run({("example.com", "TXT"): _txt(["v=spf1 ~all"])})
    assert out["policy"] == "~all"

def test_spf_plus_all_critical():
    out = _run({("example.com", "TXT"): _txt(["v=spf1 +all"])})
    assert out["policy"] == "+all"

def test_spf_multiple_records():
    out = _run({("example.com", "TXT"): _txt(["v=spf1 -all", "v=spf1 -all"])})
    assert out["multiple"] is True

def test_spf_nested_includes_counted():
    out = _run({
        ("example.com", "TXT"): _txt(["v=spf1 include:a.com include:b.com -all"]),
        ("a.com", "TXT"): _txt(["v=spf1 include:c.com -all"]),
        ("b.com", "TXT"): _txt(["v=spf1 a -all"]),
        ("c.com", "TXT"): _txt(["v=spf1 mx -all"]),
    })
    assert out["lookup_count"] == 5

def test_spf_loop():
    out = _run({
        ("example.com", "TXT"): _txt(["v=spf1 include:a.com -all"]),
        ("a.com", "TXT"): _txt(["v=spf1 include:example.com -all"]),
    })
    assert any("loop" in s.lower() for s in out["syntax_issues"])

def test_spf_sibling_duplicate_not_loop():
    out = _run({
        ("example.com", "TXT"): _txt(["v=spf1 include:a.com include:a.com -all"]),
        ("a.com", "TXT"): _txt(["v=spf1 -all"]),
    })
    assert not any("loop" in s.lower() for s in out["syntax_issues"])

def test_spf_lookup_limit():
    def q(h, t, r=None, **kw):
        if t == "TXT" and h == "example.com":
            return _txt(["v=spf1 " + " ".join(
                f"include:d{i}.com" for i in range(12)) + " -all"])
        return DnsResult(h, t, "empty")

    with patch("modules.email_security.query_ex", side_effect=q):
        out = email_security.check_spf("example.com")
    assert out["lookup_limit_exceeded"] is True

def test_spf_void_lookups():
    out = _run({
        ("example.com", "TXT"): _txt(
            ["v=spf1 include:a.com include:b.com include:c.com -all"]),
    })
    assert out["void_lookups"] == 3

def test_spf_redirect_counted():
    out = _run({
        ("example.com", "TXT"): _txt(["v=spf1 redirect=_spf.example.net"]),
        ("_spf.example.net", "TXT"): _txt(["v=spf1 -all"]),
    })
    assert out["lookup_count"] == 1

def test_dmarc_valid_reject():
    out = _run({("_dmarc.example.com", "TXT"): _txt(["v=DMARC1; p=reject; rua=mailto:a@b.com"])},
               fn=email_security.check_dmarc)
    assert out["present"] and out["policy"] == "reject"

def test_dmarc_none():
    out = _run({("_dmarc.example.com", "TXT"): _txt(["v=DMARC1; p=none"])},
               fn=email_security.check_dmarc)
    assert out["policy"] == "none"