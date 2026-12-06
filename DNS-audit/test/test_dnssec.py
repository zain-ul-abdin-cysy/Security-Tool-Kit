from unittest.mock import patch
from modules import dnssec
from utils.helpers import DnsResult

def test_unsigned():
    with patch("modules.dnssec.query_ex",
               side_effect=lambda h, t, r=None, **kw: DnsResult(h, t, "empty")):
        out = dnssec.assess("example.com")
    assert out["validation_status"] == "unsigned"
    assert out["ds_match"] is None
    assert out["dnskey_valid"] is None
    assert out["chain_of_trust_valid"] is None

def test_ds_without_dnskey_is_broken():
    class FakeDS:
        key_tag = 1
        algorithm = 8
        digest_type = 2
        class digest:
            @staticmethod
            def hex():
                return "00"

    def q(h, t, r=None, **kw):
        if t == "DS":
            return DnsResult(h, t, "ok",
                             records=["fake"], rrset=[FakeDS()])
        return DnsResult(h, t, "empty")
    with patch("modules.dnssec.query_ex", side_effect=q):
        out = dnssec.assess("example.com")
    assert out["validation_status"] == "broken"
    assert out["chain_of_trust_valid"] is False